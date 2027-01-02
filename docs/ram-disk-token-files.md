# Keeping token files on a RAM disk

Some software tokens force every write to disk (`fsync`, `fdatasync`, or a
database that syncs the same way). A test run makes a very large number of
calls, so with those tokens a large run can spend most of its time waiting for
the disk, and parallel workers on one machine wait for each other too.

For large runs against such a token, keep the token's own files on a RAM disk
(`tmpfs` on Linux, a RAM disk on macOS or Windows, or `--tmpfs` in Docker)
while leaving `pkcs11-check` reports on normal storage. Moving only the reports
or the [files of the run](#the-files-of-the-run) to memory hardly helps; the
token's own files make the difference.

The gain depends on the token, so measure before assuming:

- Tokens that sync every write can be much faster in memory. FreeHSM, for
  example, waits for the disk after every change: the same 107,447-case run
  took 2,592 s with its token files on disk and 655 s with them in memory.
- SoftHSM2 does not benefit from a RAM disk; its `directories.tokendir` can
  stay on normal storage.

## What to keep in memory

Keep all of the token's own files on the RAM disk: the token store or
database, its logs, and any other state it writes. Point the directory or file
named in the token's configuration at the RAM disk. For example, a token that
stores its objects in SQLite keeps a database path in its configuration; place
that database on the RAM disk.

## Linux

Point the token directory at a directory under `/dev/shm`, or mount a dedicated
`tmpfs`. Leave reports (`--output-file`) on normal storage.

```bash
mkdir -p /dev/shm/pk-tokens
# Point the token's store directory or database path at /dev/shm/pk-tokens,
# and keep --output-file on normal storage, for example ./reports/results.json
```

`/dev/shm` uses RAM, and its contents may still be swapped to disk.

## macOS and Windows

Create a RAM disk and place the token's store directory or database path on it.
Reports stay on normal storage.

## Docker

Use `--tmpfs` for the token directory, and keep `/out` on a normal bind mount
(`-v`) so reports persist after the container stops:

```bash
docker run --rm --tmpfs /path/to/token-dir:rw,noexec,nosuid \
  -v "$PWD/reports:/out" <image> <command>
```

A `--tmpfs` mount starts empty and hides any files baked into the image at that
path. Initialize the token, or copy seed files in, after the container starts
instead of relying on a token created during `docker build`.

If you use `/dev/shm` instead of `--tmpfs`, note that Docker gives a container
64 MB there by default; increase it with `--shm-size`.

## Parallel workers

Give each worker its own in-memory token directory, such as its own `--tmpfs`
mount in Docker, so workers do not share token files.

## The files of the run

A run has files of its own: the state file, and beside it a report of each
finished test file and the list of the calls. `--state-file` moves them all:

```bash
pkcs11-check test --module /path/to/module.so \
  --state-file /dev/shm/pk-run/state.json --output-file ./reports/results.json
```

This makes a run hardly faster, because it does not wait for the disk there. If
you do it anyway:

- A large run needs up to 500 MB there, besides the memory that the tests need.
- The files stay after the run. Delete the folder when you have the reports.
- `--resume` continues from these files. When the machine restarts they are
  gone, and with them the results of a run that was killed before its reports.

`pkcs11-check ci` keeps these files beside its reports and deletes them at the
end.

## Limits

- Contents are lost when the RAM disk is unmounted, the machine restarts, or
  the container stops. Use this only for disposable test tokens, never for
  keys you need to keep.
- It uses RAM, and `tmpfs` contents may still be swapped to disk.
- Keep reports (`--output-file`) on normal storage, or copy them out before
  unmounting or stopping a container.
- This does not apply to hardware tokens or network HSMs.
- To test how a token handles a power loss or a full disk, use a real disk.
