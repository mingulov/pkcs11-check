"""Shared prior-shard snapshot/restore mechanics (039 A#7 donor extraction).

MX3-parity rollback for report publication, extracted behavior-preserving
from the ``--isolation none`` assembly (the donor): the snapshot loop and
the three restore passes below are the donor's code with the snapshot
state carried on the instance instead of closures. Callers own the
artifact SET (the ``(path, label)`` pairs), the trigger (which faults
roll back), and the commit signal; this module owns snapshot/restore
MECHANICS over those pairs plus link/entry semantics. Dependency-neutral:
stdlib only plus an ``on_warning`` callback -- never ``test_cmd`` or
``file_runner``.
"""

from __future__ import annotations

import errno
import os
import stat
import uuid
from collections.abc import Callable, Sequence
from pathlib import Path

from pkcs11_check.core._durability_io import replace_when_free


def _path_is_linked(path: Path) -> bool:
    """True when a write to ``path`` lands through a link (MX1).

    The run's summary/sibling writers (``write_text``/``write_bytes``)
    follow symlinks and share hardlinked inodes, so rollback must use
    the same write-through semantics there: a temp-file + rename would
    restore the directory entry while the linked bytes keep this run's
    file. A vanished path compares as plain (the rename arm then
    recreates the entry). QX1: the predicate still reports a symlink
    as linked, but the restore routes a link by SNAPSHOT kind -- a
    link where the snapshot saw a plain file is a file->link flip
    and is dropped, not written through.
    """
    try:
        return path.is_symlink() or path.stat().st_nlink > 1
    except OSError:
        return False


def _strict_created_target(link_path: Path) -> Path | None:
    """Resolve a dangling symlink to the exact target a write would create (PX1).

    Hop-by-hop strict resolution: every component but the FINAL one
    must exist, with symlinks expanded eagerly (kernel-style, so a
    ``..`` after a link pops the resolved target, not the spelling).
    Returns the absolute resolved final path when all parents are
    present (the writer's write lands there); None when any parent
    is missing or not a directory (POSIX open then fails ENOENT /
    ENOTDIR, so the writer can never create anything and rollback
    must unlink nothing). Raises OSError on resolution faults (a
    vanished cwd, races, loops past SYMLOOP_MAX): the caller keeps
    the NX1 lexical fallback there.
    """
    base = link_path if link_path.is_absolute() else Path(os.getcwd()) / link_path
    anchor = base.anchor
    rest: list[str] = list(base.parts[1:])
    resolved: list[str] = []
    followed = 0
    index = 0
    while index < len(rest):
        component = rest[index]
        if component in ("", "."):
            index += 1
            continue
        if component == "..":
            if resolved:
                resolved.pop()
            index += 1
            continue
        probe = Path(anchor, *resolved, component)
        try:
            mode = os.lstat(probe).st_mode
        except FileNotFoundError:
            if index == len(rest) - 1:
                return probe
            return None
        except NotADirectoryError:
            # An ancestor is a file, not a dir: open fails ENOTDIR
            # whatever follows, so this is unreachable too.
            return None
        if stat.S_ISLNK(mode):
            followed += 1
            if followed > 40:
                raise OSError(errno.ELOOP, f"too many links resolving {link_path}")
            target = Path(os.readlink(probe))
            if target.is_absolute():
                anchor = target.anchor
                resolved = []
                rest = list(target.parts[1:]) + rest[index + 1 :]
            else:
                rest = list(target.parts) + rest[index + 1 :]
            index = 0
            continue
        # 039 S1: a traversed non-final component must be a directory
        # AFTER symlink expansion -- a regular-file ancestor followed
        # by ".." resolved here where the kernel returns ENOTDIR, so
        # the fallback would authorize a replace the write could never
        # reach (the final component may still be the missing target).
        if index != len(rest) - 1 and not stat.S_ISDIR(mode):
            return None
        resolved.append(component)
        index += 1
    return Path(anchor, *resolved)


class PriorShardRollback:
    """Snapshot + three-pass restore over caller-supplied artifact pairs.

    The constructor snapshots every pair BEFORE the caller's first
    write (LX2); :meth:`rollback` restores them in order -- entries,
    then plain files, then write-throughs -- so no write-through ever
    lands on an incomplete chain. Restoring never raises: a failed
    restore warns through ``on_warning`` and never masks the error it
    runs under. A snapshot read fault other than FileNotFoundError
    propagates from the constructor -- clobbering bytes that cannot
    be restored is refused (HX1-manifest precedent).
    """

    def __init__(
        self,
        pairs: Sequence[tuple[Path, str]],
        *,
        on_warning: Callable[[str], None],
    ) -> None:
        self._pairs = list(pairs)
        self._on_warning = on_warning
        # LX2: snapshot every output-dir artifact below BEFORE the first
        # write, so a failed summary write (MX3) or stream replace can
        # roll the shard back to its exact pre-run bytes. Only
        # FileNotFoundError means absent; any other read fault propagates
        # -- clobbering bytes we cannot restore is refused
        # (HX1-manifest precedent), with nothing clobbered yet.
        self._prior_bytes: dict[Path, bytes | None] = {}
        # NX1: a DANGLING symlink reads as FileNotFoundError but is NOT
        # plain "absent" -- the run's write through it CREATES the
        # target. Record the raw link target alongside the bytes (None
        # when the path is no link) so rollback can remove the created
        # target and recreate the link exactly. QX1: a LIVE link reads
        # its target's bytes without error, so its raw target is recorded
        # in the read-ok arm too -- rollback compares full entry identity
        # (link-ness + target) either way, never mere existence.
        # OX1: chains (A->B->C) need the FULLY-RESOLVED final target
        # too: the run's write lands there, so unlinking the recorded
        # first hop would delete the operator's middle link and strand
        # the new bytes. Recorded at snapshot time (never re-resolved
        # at rollback -- a planted link must not divert the unlink).
        # PX1: the resolution is STRICT hop-by-hop (never the non-strict
        # realpath: it collapses missing parents lexically, so a link
        # like missing/../notes.json resolved to the live notes.json and
        # rollback deleted bytes the writer could never reach). A missing
        # parent means the writer's open faults: nothing can be created
        # there, so no created target is recorded (the rollback then
        # unlinks nothing -- link state is already as-was). Only a
        # dangling FINAL link (all parents present) records a
        # created-target unlink.
        self._prior_links: dict[Path, str | None] = {}
        self._prior_targets: dict[Path, str | None] = {}
        self._prior_unreachable: set[Path] = set()
        # NX3: record the permission bits beside the bytes so the
        # plain-file restore can chmod back to the prior mode before
        # the replace (DX4 stamper precedent) instead of publishing
        # prior bytes at the process umask. None when the path was
        # absent (the unlink arm creates no file, so no mode question
        # arises) or the stat raced (the restore then keeps the
        # restrictive staging mode -- the safe direction).
        self._prior_modes: dict[Path, int | None] = {}
        for _snap_path, _snap_label in self._pairs:
            del _snap_label
            if _snap_path in self._prior_bytes:
                # KX2 alias (summary requested AT a sibling path): one
                # path, one snapshot entry -- both labels restore the
                # same pre-run bytes whatever the pair order.
                continue
            self._prior_links[_snap_path] = None
            self._prior_targets[_snap_path] = None
            self._prior_modes[_snap_path] = None
            try:
                self._prior_bytes[_snap_path] = _snap_path.read_bytes()
            except FileNotFoundError:
                self._prior_bytes[_snap_path] = None
                if _snap_path.is_symlink():
                    try:
                        self._prior_links[_snap_path] = os.readlink(_snap_path)
                    except OSError:
                        # Raced away between the read and the readlink:
                        # the entry is effectively absent now (plain
                        # unlink arm).
                        pass
                    else:
                        try:
                            _strict_target = _strict_created_target(_snap_path)
                        except OSError:
                            # Unresolvable (a vanished cwd under a
                            # relative path): the rollback falls back
                            # to the lexical first hop (NX1 shape).
                            pass
                        else:
                            if _strict_target is None:
                                self._prior_unreachable.add(_snap_path)
                            else:
                                self._prior_targets[_snap_path] = str(_strict_target)
            else:
                # QX1: the bytes above may have been read THROUGH a live
                # link, so record the link-ness beside them -- rollback
                # recreates a flipped or dropped link instead of restoring
                # a bare regular file.
                if _snap_path.is_symlink():
                    try:
                        self._prior_links[_snap_path] = os.readlink(_snap_path)
                    except OSError:
                        # Raced away between the read and the readlink:
                        # fall back to the plain-file restore (a link
                        # reappearing there is then dropped as a
                        # file->link flip).
                        pass
                try:
                    self._prior_modes[_snap_path] = stat.S_IMODE(_snap_path.stat().st_mode)
                except OSError:
                    # Raced away after a successful read: keep the
                    # staged restore restrictive (0600) rather than
                    # guessing the lost mode.
                    pass
        # SX1: identities AND realpaths phase 2a already restored --
        # phase 2b skips a write-through to any of them (the same
        # snapshot bytes 2a just wrote, so rewriting the target could
        # only mix them on a fault after the first byte). Populated on
        # success only: a failed 2a restore
        # leaves no record, so 2b still repairs through the link.
        # Keyed on file identity (st_dev, st_ino) -- TX2: bind mounts
        # alias one file under two strings, so a string-only set misses
        # and the original fault-after-truncation destroys the prior
        # bytes again -- PLUS the realpath strings: UX2 -- zero-inode
        # filesystems (SSHFS without use_ino, some FUSE) alias
        # DISTINCT files under (st_dev, 0), so an identity-only set
        # over-skips a required write. Skip iff a NONZERO identity
        # matches or the realpath string matches.
        self._restored_identities: set[tuple[int, int]] = set()
        self._restored_realpaths: set[str] = set()

    def rollback(self) -> None:
        """Restore every pair to its snapshot bytes (never raises)."""
        for _restore_pass in (
            self._restore_prior_entry,
            self._restore_prior_file,
            self._restore_prior_through,
        ):
            for _snap_path, _snap_label in self._pairs:
                _restore_pass(_snap_path, _snap_label)

    def _restore_prior_entry(self, path: Path, label: str) -> None:
        # RX1 phase 1: entry surgery ONLY -- recreate recorded links,
        # drop created/flipped entries, remove run-created targets.
        # NO content writes of any kind (not even the plain
        # temp+replace): every write-through in phase 2 must find its
        # full chain already complete, so no write can ever create an
        # interim regular file at the process umask holding prior
        # bytes (a coverage link restored and written while its
        # provisioning middle link was still absent published the
        # 0600 target bytes at 0644 until the next restore removed
        # the copy). Arm semantics from the snapshots above: None
        # bytes with no recorded link means absent (delete what we
        # wrote); None bytes WITH a recorded link is a dangling
        # pre-run link (NX1: remove the target the run's write
        # created, then recreate the link exactly -- OX1: the removed
        # target is the FULLY-RESOLVED one, so chains restore exactly
        # with the middle links untouched; PX1: a missing-parent link
        # records no target, so rollback unlinks nothing past the
        # entry itself); a recorded LIVE link recreates its entry
        # here and takes its bytes in phase 2b. QX1: a kind flip in
        # either direction restores the recorded KIND -- a created
        # regular file (or a dropped entry, or a different link)
        # where the snapshot saw a link is removed and the link
        # recreated; a link where the snapshot saw a plain file is
        # dropped by the phase-2a file arm beside its replace.
        # Never raises: a failed restore warns loudly and never masks
        # the error it runs under.
        prior = self._prior_bytes[path]
        prior_link = self._prior_links[path]
        prior_target = self._prior_targets[path]
        # QX1: the CURRENT entry identity, read once -- every
        # link-recorded arm below compares full identity (link-ness +
        # target), never mere existence. None covers missing,
        # non-link, and read faults alike: all differ from any
        # recorded link.
        try:
            _current_link: str | None = os.readlink(path)
        except OSError:
            _current_link = None
        try:
            if prior is None and prior_link is not None and path in self._prior_unreachable:
                # PX1: strict resolution proved a missing parent at
                # snapshot, so the writer's write faulted without
                # creating anything THROUGH this link (and the unlink
                # arm, if it ran, only dropped the entry): rollback
                # unlinks NOTHING past the entry itself. QX1: the
                # entry itself is still compared by FULL identity -- a
                # sibling writer can create a regular file AT this
                # path (write-through via another link), and existence
                # alone would then skip the restore and leave the new
                # file beside the old stream. Whenever the current
                # entry is not the recorded link, it is removed (entry
                # removal never follows) and the link recreated.
                if _current_link != prior_link:
                    path.unlink(missing_ok=True)
                    os.symlink(prior_link, path)
            elif prior is None and prior_link is not None:
                # OX1: remove what the run's write created (the
                # resolved final target -- dangling at snapshot, so
                # anything there now is ours; the middle links are
                # the operator's and stay untouched), then recreate
                # the recorded first hop exactly. os.unlink never
                # follows the final component, and the target was
                # resolved at snapshot (never re-resolved here), so
                # a planted link cannot divert this off the shard.
                created = (
                    Path(prior_target) if prior_target is not None else (path.parent / prior_link)
                )
                created.unlink(missing_ok=True)
                path.unlink(missing_ok=True)
                os.symlink(prior_link, path)
            elif prior is None:
                path.unlink(missing_ok=True)
            elif prior_link is not None:
                # QX1: the snapshot saw a LIVE link (its target's bytes
                # were read through it). A flipped entry (created
                # regular file, dropped entry, different link) is
                # removed and the recorded link recreated; the prior
                # target bytes go through in phase 2b, after every
                # middle link is back. Entry removal never follows
                # the final component, so a stranger target is never
                # touched.
                if _current_link != prior_link:
                    path.unlink(missing_ok=True)
                    os.symlink(prior_link, path)
            elif _path_is_linked(path) and not path.is_symlink():
                # Hardlinked only (MX1 write-through) -- deferred to
                # phase 2b. A symlink here is a file->link flip (QX1)
                # and falls to the phase-2a file arm, which drops the
                # link entry instead of writing through it.
                pass
            else:
                # Snapshot-plain regular restore -- deferred to the
                # phase-2a file arm (a plain entry can be another
                # link's middle hop, so it lands after ALL entries
                # and before ANY write-through).
                pass
        except OSError as restore_exc:
            if prior is None and prior_link is None:
                # Removal-only arm: a failed unlink leaves the run's
                # file in place -- nothing was removed, so absence is
                # impossible and the old text stays accurate.
                self._on_warning(
                    f"prior {label} could not be restored "
                    f"({path}: {restore_exc}); the shard keeps this run's "
                    "file beside the prior stream"
                )
            else:
                # RX3: entry surgery unlinks before it relinks, so a
                # failed relink leaves the entry ABSENT -- "keeps
                # this run's file" would be false.
                self._on_warning(
                    f"prior {label} entry could not be restored "
                    f"({path}: {restore_exc}); the entry may be absent "
                    "beside the prior stream"
                )

    def _restore_prior_file(self, path: Path, label: str) -> None:
        # RX1 phase 2a: plain-file contents via temp-file + rename for
        # snapshot-plain paths (a QX1 file->link flip drops the link
        # entry first -- unlink never follows, so the stranger target
        # is never touched). Runs after ALL entries are recreated and
        # before ANY write-through: a plain entry can be another
        # link's middle hop, so it must exist first. Staged
        # restrictive with the recorded prior mode carried over before
        # the replace (NX3: DX4 stamper precedent -- restoring 0600
        # bytes at the process umask would widen evidence the
        # operator kept private). No-op for link/absent snapshots and
        # for hardlinked entries (phase 2b). Never raises: a failed
        # restore warns loudly and never masks the error it runs
        # under.
        prior = self._prior_bytes[path]
        prior_link = self._prior_links[path]
        prior_mode = self._prior_modes[path]
        if prior is None or prior_link is not None:
            return
        if _path_is_linked(path) and not path.is_symlink():
            return
        try:
            if path.is_symlink():
                path.unlink(missing_ok=True)
            tmp_path = path.with_name(f"{path.name}.tmp-{os.getpid()}-{uuid.uuid4().hex[:8]}")
            try:
                # Created restrictive BEFORE any byte lands (NX3):
                # write_bytes would stage the prior report under
                # the process umask (0644 with umask 022),
                # readable to other local users -- and the
                # replace would then publish it at that wider
                # mode. os.chmod is the win32-safe spelling
                # already in use.
                fd = os.open(tmp_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
                try:
                    handle = os.fdopen(fd, "wb")
                except BaseException:
                    os.close(fd)
                    raise
                with handle:
                    handle.write(prior)
                if prior_mode is not None:
                    # The rename swaps the file for a new one:
                    # carry the recorded prior mode over first so
                    # the restored file keeps it (a chmod failure
                    # ABORTS the restore -- the except below
                    # unlinks the staging file and the outer
                    # handler warns (RX3 text): never prior bytes
                    # at the wrong mode.
                    os.chmod(tmp_path, prior_mode)
                replace_when_free(tmp_path, path)
                # SX1: record the restored target identity AND its
                # realpath string (never raises: a stat/resolve
                # fault simply leaves no record, so 2b writes
                # through as before). UX2: zero-inode filesystems
                # report st_ino == 0 for EVERY file, so the
                # identity alone cannot tell restored targets from
                # strangers there -- the string arm below keeps
                # those distinct paths separate.
                try:
                    _restored_stat = os.stat(path)
                except OSError:
                    pass
                else:
                    self._restored_identities.add((_restored_stat.st_dev, _restored_stat.st_ino))
                try:
                    self._restored_realpaths.add(os.path.realpath(path))
                except OSError:
                    pass
            except OSError:
                try:
                    tmp_path.unlink(missing_ok=True)
                except OSError:
                    pass
                raise
        except OSError as restore_exc:
            # RX3: a missing or flip-dropped entry stays absent when
            # the replace fails, so "keeps this run's file" would be
            # false -- the entry may be absent.
            self._on_warning(
                f"prior {label} could not be restored "
                f"({path}: {restore_exc}); the entry may be absent "
                "beside the prior stream"
            )

    def _write_back_prior(
        self, path: Path, prior: bytes, prior_mode: int | None, resolve_from: Path
    ) -> None:
        # 039 S1: size-preserving write-back for link/hardlink
        # restores. The truncating write opened then wrote, so a fault
        # between the open and the completed write left a torn target;
        # the r+b write-back never truncates, so a before-first-byte
        # fault leaves the on-disk bytes intact and a partial fault
        # preserves the size (prior[:k] + disk[k:]). The guarantee is
        # intact-before-first-byte + preserved size + link survival --
        # not torn-free restoration in general. A FileNotFoundError
        # from the r+b open is today's TX2-create shape: resolve the
        # recorded spelling STRICTLY first (never a through-link
        # open, never non-strict realpath -- both reintroduce the PX1
        # collapse class); a provable target takes the atomic-create
        # fallback (stage 0600 + chmod to the snapshot-recorded mode +
        # replace), while an unprovable target (None or a resolution
        # fault) re-raises the ORIGINAL open fault so the caller's
        # warn fires with nothing created and nothing touched. May
        # raise OSError (the caller warns); closes every handle
        # before raising (Windows handle rule).
        try:
            handle = path.open("r+b")
        except FileNotFoundError:
            try:
                strict_target = _strict_created_target(resolve_from)
            except OSError:
                strict_target = None
            if strict_target is None:
                raise
            staging = strict_target.with_name(
                f"{strict_target.name}.tmp-{os.getpid()}-{uuid.uuid4().hex[:8]}"
            )
            try:
                fd = os.open(staging, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
                try:
                    staging_handle = os.fdopen(fd, "wb")
                except BaseException:
                    os.close(fd)
                    raise
                with staging_handle:
                    staging_handle.write(prior)
                if prior_mode is not None:
                    os.chmod(staging, prior_mode)
                replace_when_free(staging, strict_target)
            except OSError:
                try:
                    staging.unlink(missing_ok=True)
                except OSError:
                    pass
                raise
            return
        with handle:
            handle.write(prior)
            handle.truncate(len(prior))
            handle.flush()
            os.fsync(handle.fileno())

    def _restore_prior_through(self, path: Path, label: str) -> None:
        # RX1 phase 2b: write-throughs ONLY, after every entry and
        # every plain file is back. A live link restores by writing
        # through (MX1: same write-through semantics as the run's
        # writers, so the link target/sibling holds the prior bytes
        # too -- atomicity not required on that arm) -- but ONLY when
        # the entry still is the recorded link resolving to a live
        # target: otherwise the write would CREATE a regular file at
        # the process umask (the RX1 hole) or clobber a stranger
        # entry, so the contents are skipped loudly instead. SX1: a
        # target phase 2a already restored is skipped silently (same
        # snapshot bytes -- a second write-back could only mix them
        # on a fault); the compare is file identity
        # (TX2: a nonzero (st_dev, st_ino) match) OR the realpath
        # string (UX2: a zero inode proves nothing on SSHFS/FUSE
        # mounts, so zero-ino targets match by string only).
        # Hardlinked entries (MX1) write through as before. No-op for
        # plain/absent snapshots. Never raises.
        prior = self._prior_bytes[path]
        if prior is None:
            return
        prior_link = self._prior_links[path]
        prior_mode = self._prior_modes[path]
        try:
            if prior_link is not None:
                # The S1 fallback resolves the RECORDED link string
                # relative to the link's directory (NX1 spelling, not
                # the live entry -- phase 1 already restored it, but
                # the record is the stable input).
                _link_spelling = Path(prior_link)
                _resolve_input = (
                    _link_spelling if _link_spelling.is_absolute() else path.parent / _link_spelling
                )
                try:
                    _current_link: str | None = os.readlink(path)
                except OSError:
                    _current_link = None
                if _current_link != prior_link or not path.exists():
                    self._on_warning(
                        f"prior {label} contents were not restored through the link "
                        f"({path} does not resolve to the recorded target); "
                        "the entry may be absent beside the prior stream"
                    )
                else:
                    try:
                        _through_stat = os.stat(path)
                    except OSError:
                        # TX2: unproven target -- write anyway (the
                        # link may have gone dangling since the
                        # exists check above, and NX1 says the write
                        # then CREATES the target with the prior
                        # bytes; the S1 write-back takes the
                        # strict-resolved atomic-create fallback on
                        # that shape).
                        self._write_back_prior(path, prior, prior_mode, _resolve_input)
                    else:
                        # UX2: skip on a NONZERO identity match (TX2
                        # bind-mount alias) or a realpath-string
                        # match (the same path 2a restored). A zero
                        # inode proves nothing -- SSHFS/FUSE report
                        # 0 for every file -- so zero-ino targets
                        # with differing strings write through (as
                        # before the TX2 change); an empty string
                        # (resolve fault) never matches.
                        try:
                            _through_real = os.path.realpath(path)
                        except OSError:
                            _through_real = ""
                        _through_identity = (
                            _through_stat.st_dev,
                            _through_stat.st_ino,
                        )
                        if not (
                            (
                                _through_stat.st_ino != 0
                                and _through_identity in self._restored_identities
                            )
                            or (_through_real != "" and _through_real in self._restored_realpaths)
                        ):
                            self._write_back_prior(path, prior, prior_mode, _resolve_input)
            elif _path_is_linked(path) and not path.is_symlink():
                # Hardlinked entries (MX1): the spelling resolves to
                # itself, so the fallback creates in place when the
                # name vanished (today's create intent, preserved).
                self._write_back_prior(path, prior, prior_mode, path)
        except OSError as restore_exc:
            self._on_warning(
                f"prior {label} could not be restored "
                f"({path}: {restore_exc}); the shard keeps this run's "
                "file beside the prior stream"
            )
