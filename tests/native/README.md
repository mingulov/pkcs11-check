# Native contract fixture (QE3-minimal)

`contract_fixture.c` is a tiny hand-written PKCS#11 module used only by
`tests/test_native_contract_fixture.py` to prove that native reporting
distinguishes returned errors from process termination.

Mode is selected at runtime via `PKCS11_CONTRACT_FIXTURE_MODE`:

| Mode | Behavior |
| --- | --- |
| `healthy` | Initialize/Open/Login/Close/Finalize all return `CKR_OK` |
| `returned-error` | `C_OpenSession` returns `CKR_FUNCTION_FAILED` |
| `abrupt` | `C_OpenSession` raises `SIGSEGV` |
| `hang` | `C_OpenSession` pauses forever |
| `exit0-close` | `C_CloseSession` calls `exit(0)` |
| `exit0-finalize` | `C_Finalize` calls `exit(0)` |
| `hang-finalize` | `C_Finalize` never returns |

`PKCS11_CONTRACT_FIXTURE_LOG` names a file that gets a line for each `C_Initialize` and
`C_Finalize`.

The fixture is test infrastructure: it is not shipped provider content,
not a reference implementation, and must never become a runtime
dependency of the installed package. It compiles against the vendored
public-domain headers in `third_party/pkcs11-headers/3.2/`.

`otp_fixture.c` is a second one, used by `tests/test_otp_counter_processes.py`: one HOTP key
with its own counter, in the file `OTP_FIXTURE_FILE`, for several processes.
`OTP_FIXTURE_FAULT` is `unlocked` (two processes read the same counter) or `cached` (each
process has its own one). The rules above apply to it too.
