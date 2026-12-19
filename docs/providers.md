# PKCS#11 implementations exercised

pkcs11-check runs against *any* PKCS#11 module you point it at. This page lists
the open-source implementations it is regularly exercised against, with upstream
links. It is evidence of breadth, not a compatibility guarantee or an
endorsement; behavior is observed, not certified.

Exact versions are intentionally omitted: they move over time, and pkcs11-check
is not pinned to any of them. For the precise build used in a given run, see that
run's own evidence.

Several of the C/C++ implementations are additionally exercised under a separate
*AddressSanitizer + UBSan* build, so memory-safety findings surface as crashes
under instrumentation. Those are marked *ASAN* below.

## Software HSMs and tokens

| Implementation | Language | Upstream |
|---|---|---|
| SoftHSM2 *(ASAN)* | C/C++ | [softhsm/SoftHSMv2](https://github.com/softhsm/SoftHSMv2) |
| Kryoptic | Rust | [latchset/kryoptic](https://github.com/latchset/kryoptic) |
| NSS softoken *(ASAN)* | C | [mozilla/nss](https://github.com/mozilla/nss) |
| OpenCryptoki *(ASAN)* | C | [opencryptoki/opencryptoki](https://github.com/opencryptoki/opencryptoki) |
| wolfPKCS11 *(ASAN)* | C | [wolfSSL/wolfPKCS11](https://github.com/wolfSSL/wolfPKCS11) |
| corePKCS11 | C | [FreeRTOS/corePKCS11](https://github.com/FreeRTOS/corePKCS11) |
| FreeHSM (C) *(ASAN)* | C | [afchine1337/freehsm](https://github.com/afchine1337/freehsm) |
| BouncyHSM | C# | [harrison314/BouncyHsm](https://github.com/harrison314/BouncyHsm) |
| Craton HSM (core) | - | [craton-co/craton-hsm-core](https://github.com/craton-co/craton-hsm-core) |
| Cryptech Open HSM | C | [cryptech.is sw/pkcs11](https://git.cryptech.is/sw/pkcs11) |

Cryptech is the open-source Cryptech HSM stack; in this suite it is exercised as
an in-process software build (no FPGA board required).

For faster runs against software tokens that sync writes to disk (`fsync` /
`fdatasync`), keep disposable token files (such as `directories.tokendir` for
SoftHSM2 or the SQLite database path for Kryoptic) on a RAM disk (`/dev/shm` or
`tmpfs` on Linux, `--tmpfs` in Docker, or a RAM disk on macOS/Windows) and give
each parallel worker its own in-memory directory. Keep reports on normal
storage. Only use this for disposable test tokens (lost on unmount/restart, uses
RAM and may swap to disk, not applicable to hardware tokens or network HSMs, and
unsuitable for power-loss or full-disk tests); see
[getting-started-softhsm2.md](getting-started-softhsm2.md) and
[docker-examples.md](docker-examples.md).

## TPM-backed

| Implementation | Language | Upstream |
|---|---|---|
| tpm2-pkcs11 | C | [tpm2-software/tpm2-pkcs11](https://github.com/tpm2-software/tpm2-pkcs11) |
| wolfPKCS11 (wolfTPM backend) | C | [wolfSSL/wolfPKCS11](https://github.com/wolfSSL/wolfPKCS11) + [wolfSSL/wolfTPM](https://github.com/wolfSSL/wolfTPM) |
| OP-TEE PKCS#11 TA | C (TEE) | [OP-TEE/optee_os](https://github.com/OP-TEE/optee_os) |

No physical secure hardware is required: the TPM-backed modules run against a
software TPM. `tpm2-pkcs11` is exercised against a software TPM provided by
[swtpm](https://github.com/stefanberger/swtpm) +
[libtpms](https://github.com/stefanberger/libtpms); the wolfTPM backend uses
wolfTPM's built-in simulator; and the OP-TEE TA runs inside a QEMU-emulated TEE.

## Network and cloud key services

| Implementation | Language | Upstream |
|---|---|---|
| Google Cloud KMS (kmsp11) | C++ | [GoogleCloudPlatform/kms-integrations](https://github.com/GoogleCloudPlatform/kms-integrations) |
| Cosmian KMS (key-management server) | Rust | [cosmian/kms](https://github.com/cosmian/kms) |
| Nitrokey NetHSM (network HSM) | Rust | [Nitrokey/nethsm-pkcs11](https://github.com/Nitrokey/nethsm-pkcs11) |

NetHSM is a network HSM accessed over a REST API (not a hosted cloud KMS); in
this suite the NetHSM appliance runs as a co-located container and the
nethsm-pkcs11 module bridges PKCS#11 to it. kmsp11 bridges to Google Cloud KMS
(exercised against a local fake), and Cosmian KMS runs as a local server.

## Smart cards and simulators

| Implementation | Language | Upstream |
|---|---|---|
| Pico HSM (SmartCard-HSM emulation) | C | [polhenarejos/pico-hsm](https://github.com/polhenarejos/pico-hsm) |
| IsoApplet on jcardsim | Java | [philipWendland/IsoApplet](https://github.com/philipWendland/IsoApplet) + [ph4r05/jcardsim](https://github.com/ph4r05/jcardsim) |
| PivApplet (PIV smart card) | Java | [arekinath/PivApplet](https://github.com/arekinath/PivApplet) |

## Stubs and harness mocks

These are not real cryptographic providers; they return canned values or
implement only a minimal surface, and are used to exercise pkcs11-check's own
plumbing rather than to find crypto findings.

| Implementation | Language | Upstream |
|---|---|---|
| pkcs11-mock | C | [Pkcs11Interop/pkcs11-mock](https://github.com/Pkcs11Interop/pkcs11-mock) |
| empty-pkcs11 | C | [Pkcs11Interop/empty-pkcs11](https://github.com/Pkcs11Interop/empty-pkcs11) |
