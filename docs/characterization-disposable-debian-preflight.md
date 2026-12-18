# Check the exact Debian SoftHSM capsule inputs without running them

This staging entry point accepts one local directory of reviewed archive
inputs. The only profile is Debian 13.8 (trixie) amd64, SoftHSM 2.6.1-3.
It does not install packages, initialize a token, load a provider, or
admit any real disposable test.

    pkcs11-check characterize --disposable --inspect-softhsm /absolute/path/to/offline-bundle

Use the original flat filenames from the [Debian 13.8 release](https://www.debian.org/News/2026/20261121)
and its signed stable `main/binary-amd64/Packages.xz` inventory:

- `InRelease` and `Packages.xz`
- `libsofthsm2_2.6.1-3_amd64.deb` and `softhsm2_2.6.1-3_amd64.deb`
- `libc6_2.41-12+deb13u5_amd64.deb` and `libgcc-s1_14.2.0-19_amd64.deb`
- `libssl3t64_3.5.9-1~deb13u1_amd64.deb` and `libstdc++6_14.2.0-19_amd64.deb`
- `libzstd1_1.5.7+dfsg-1_amd64.deb` and `zlib1g_1.3.dfsg+really1.3.1-1+deb13u1_amd64.deb`

The Linux x86-64 host also needs the reviewed Debian trixie stable and
automatic `debian-archive-keyring` files, as used by `/usr/bin/sqv`, plus
`/usr/bin/dpkg-deb` and `/usr/bin/readelf`. The preflight checks exact
release and index digests, both reviewed signers, package hashes from the
signed index, ten exact native files, and the transitive static ELF
`DT_NEEDED` closure and interpreter. It refuses linked or substituted files
and never executes package tooling supplied by the bundle or `ldd`.
It neither reaches the network nor consults any existing PKCS#11 config or
store. Changing release/keyring bytes requires a new review; there is no
fallback to a newer package, different distro or current `PATH`.

Success ends with `verified-provider-inputs-runtime-held`. That output is
byte verification, not a real run. Static dependency analysis does not
establish runtime resolution for a Python process that already mapped
libc, libcrypto or other shared libraries. An actual launcher first needs
an independently pinned, co-staged framework and Python runtime closure,
including the exact interpreter and its extension and wheel dependencies.
It must bind the fresh disposable token state to that same namespace,
prevent all shared library fallback, keep bootstrap-only test PINs inside,
and make the native guard verify those facts before releasing any held
case. Do not pass this package's module path to the generic runner as a
substitute. The real branch remains held; there is no owner real-run
command in this checkpoint.
