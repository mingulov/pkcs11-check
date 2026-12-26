# Probe soundness - when a crash is a finding (and when it isn't)

**Status:** governing principle. Supersedes any reading of the length-truncation
note that says "small buffer + big length = unsound, discard it."

## The default: a crash is a finding

pkcs11-check exists to find module bugs. **A crash, OOB, or corruption that a
probe triggers in a module is a finding by default.** This is the same rule as
"a segfault IS the finding" - it applies to length/count/size probes too.

The burden of proof runs one way: calling a reproducer **unsound** requires a
*specific* argument that the module did something *correct*. The absence of such
an argument means it is a finding. Do not invert this.

## The recurring error to stop making

A security probe deliberately passes a **length or count larger than the
buffer/array it provides**, then the module crashes. The mistake is to dismiss
this as "harness-induced UB - we lied about the buffer, so the module was
'correct' to over-read."

That reasoning is wrong as a blanket rule, and it has repeatedly thrown away
**real, vendor-confirmed bugs** (e.g. heap overflows accepted and fixed
upstream). Here is why it is wrong:

- The security suite's whole premise is an **untrusted caller**. Passing an
  oversized length with a short buffer is exactly what a malicious or buggy
  caller does. Simulating that is the *point*, not a harness defect.
- A module that feeds an **unvalidated caller-supplied length** into a memory
  operation (`memcpy`, slice, `malloc(len)`, `len + pad`) has a genuine
  input-validation vulnerability (CWE-20 / 120 / 131 / 190 / 789). The crash is
  the finding.
- Vendors accept these. The classes below are all real regardless of how big the
  *caller's* buffer was.

### Bug classes these probes legitimately find (unconditionally real)

- **Internal-buffer overflow** - an oversized length is stored and later used to
  `memset`/`memcpy` over a *fixed-size internal* buffer.
- **Allocation-size integer wrap** - `len + pad` or `count * sizeof` wraps,
  `malloc()` under-allocates, the following copy **writes** out of bounds.
- **Write-side overflow / truncation-to-small-then-copy-large** - a `(word32)` /
  `(int)` narrowing under-sizes a destination that is then written in full.
- **Type-pun truncation** - a 64→32 cast of a length *pointer* corrupts state.

The crash in all of these is the module corrupting **its own** memory; it does
not depend on the caller's buffer being short.

## The one genuine false-positive

There is exactly one case where the crash is *contingent on our short buffer*
and not a module defect: a 64-bit-correct module that **honestly processes a
large-but-valid length** by reading the caller's buffer, where we
under-provisioned that buffer. The module did nothing wrong; it read what the
caller (we) claimed was there.

Empirically this is rare - conformant modules reject absurd lengths
(`CKR_DATA_LEN_RANGE` / `CKR_ARGUMENTS_BAD`) rather than read gigabytes. But it
is the real kernel of caution, and it is the *only* thing the soundness rule
should guard against.

## The decisive test: make the buffer honest, then judge

Do **not** discard a reproducer because the buffer was short. Instead:

1. **Back every caller-supplied buffer to its claimed length** with a demand-zero
   mmap (the shared honeypot, `_HONEYPOT_MMAP_CODE` / `_HONEYPOT_PTR`). Demand-zero
   means a 4 GiB claim costs only the pages actually touched.
2. Re-run the probe:
   - **Still crashes with an honest buffer → unconditionally REAL.** It is an
     internal/alloc-wrap/write-side bug. Keep it; it is the finding.
   - **No longer crashes → the crash was contingent** on our short buffer. The
     residual concern ("module trusts a caller length without a fits-word32
     guard") is a *hardening* observation caught by source review or a
     truncation-correctness probe - not a memory-corruption finding.

This single step separates real findings from the one false-positive, and it
*preserves* every real crash. Reach for it before ever writing the word
"unsound."

### Un-mappable magnitudes (2^63, 2^64, ULONG_MAX)

These cannot be mmap-backed. The suite splits them by what the child actually
executed, and the split - not ASAN - decides the verdict:

- **Hostile-marked arms** (the default for un-mappable magnitudes): the child
  prints a `HOSTILE_CALLER:` marker and executes the target call with an
  explicitly unbacked (`honest=0`) huge length. The caller owns whatever
  happens next, so the parent routes the outcome to
  `_observe_hostile_caller_robustness` - crash, hang, clean return, or bare
  exit code all land as a non-normative `EXTENDED` robustness note (a pass),
  never a conformance or security finding. The only loud path is a
  Python-traceback child exit, which is a probe bug (`AssertionError`).
- **No-marker arms** (e.g. the message probes, which carry no marker): stay
  strict. A crash or hang with no marker is a hard crash-class finding via
  `assert_subprocess_completed`; read-vs-write attribution remains pending an
  ASAN rerun, and the absence of that evidence must not exonerate a provider
  crash or hang.

The same hostile-marker doctrine covers the sibling suites
(`test_arithmetic_overflow.py` for un-mappable magnitudes,
`test_ffi_alignment.py` for misaligned pointers): marked arms observe, never
fail; unmarked crashes stay loud.

## A module whose work another process does

A module may only pass the calls on: to a daemon, over a network, or to a service
that has the keys. If a call kills that process, the probe process lives on and
gets an error code, which is just what a bad argument should give. So the probe
runner asks after the calls of a probe with bad arguments
(`_probes/_survival.py`):

- it opens and closes a new session, which costs two calls per probe;
- it looks at the answer to the `C_CloseSession` for the session from before,
  which comes anyway. A service that was started again at once does not know it.

If one of them fails, the module did not survive, and the result is a `crash`,
whatever the test makes of the error code. This holds for the hostile-marked arms
too: the memory of the caller is not in the other process, so a short buffer of
the caller is no excuse for its death.

A token with room for one session, a module that never closes a session, and a
probe that ends its session itself are no crash. If the module lives but answered
`CKR_DEVICE_ERROR`, `CKR_DEVICE_REMOVED` or `CKR_TOKEN_NOT_PRESENT`, the report has
a note: an application may take a working device for a broken one.

Not asked: probes that work without a session or call `C_Finalize` themselves,
and tests that run in the process of pytest. A probe with valid calls only passes
`bad_arguments=False` to `probe_main` and costs no more than before.

## Truncation-correctness probes are a different thing

A probe that asks "does the module silently **truncate** 64→32 and produce wrong
output / process the wrong number of bytes?" is a *correctness* test, not a
memory-safety test. It must use an honest (mmap-backed) buffer and verify the
**effect** (output equivalence / bytes processed), never a reject-expectation -
otherwise it false-accuses a module that correctly honors the full length. This
is the legitimate, narrow origin of the length-truncation soundness note; do not
generalize it into "all oversized-length probes are unsound."

## Scalar overflows are always sound

When the oversized magnitude is a **scalar value** in a correctly-sized struct
(`ulTagBits`, `sLen`, a `CKA_VALUE_LEN` value in an 8-byte buffer), no buffer is
under-provisioned. The module must validate/reject; a crash is a real
internal-arithmetic bug. Keep these as-is.

## Every call is watched for writes beside a buffer

The call layer (`raw/red_zones.py`) gives the module a copy of each output buffer, list, number and
information structure, and of each value in `C_GetAttributeValue`. A zone of 256 bytes with a known
pattern stands in front of the copy and another one behind it. After the call both zones are
compared, and so are the bytes that the caller has behind the length that it declared. A write
there fails the test that made the call, as `self_contradiction`, whatever its own result is. What
only goes to the module (data, PINs, templates, mechanism parameters) must be the same after the
call; if not, the test fails as `wrong_result`. The locations in a mechanism parameter that the
standard calls an output are in a table there. In `C_UnwrapKey`, `C_UnwrapKeyAuthenticated` and
`C_DecapsulateKey` the module may change the whole mechanism, so all of that is an output.

Tests need nothing for this, and it works in probe processes too. It makes no further call to the
module, takes a few microseconds for each call, and has no switch: without it the module would write
into the memory of the test process, and a later test would pay for that.

A copy must never change what the module gets or what the test sees. So only plain shapes are
copied: numbers, lists of numbers, structures and buffers without pointers, and the values of
attributes. If anything about a call is not known for certain, the module gets the arguments of the
test as they are, and nothing about this call is checked. `red_zones.left_out()` counts these calls
and says why:

- The output can have pointers in it: `C_GetFunctionList`, `C_GetInterface`, `C_GetInterfaceList`,
  `C_AsyncComplete`, and an attribute that is a template or belongs to a vendor.
- The mechanism is not in the standard, or its output is a one-time password, which is a structure
  that points to itself. That goes for the whole operation, also for all operations of a session
  after `C_SetOperationState`, until the next one starts.
- Two arguments lead to the same memory: data that is encrypted in place, a tag behind its
  ciphertext, a length in the buffer that it is for. What the module writes through one pointer it
  must find through the other.
- The parameter of a message function that is not one of those in the standard: it may be an output.
- A pointer in a parameter or template leads to memory that is not known, so there could be another
  pointer to an output.
- The session has `CKF_ASYNC_SESSION`: the module keeps the pointers until `C_AsyncComplete`. The
  same if a function has answered `CKR_PENDING` many times in a session without that flag.

Counted there as well are single buffers that are not looked at, while the rest of the call is: a
buffer that is smaller than the length that the test declares, and memory that Python did not
allocate (a honeypot, a bad pointer on purpose). An output of more than 1 MiB is not copied: only
the bytes that the caller has behind it are compared. Of data of more than 1 MiB only the two ends
are compared.

What it cannot see:

- Reading behind a buffer.
- A write that is farther away than a zone. A write farther behind may hit the memory of the
  process, as before.
- A write beside what only goes to the module (data, a PIN, a signature). It has no zones: the
  module gets the memory of the test, and such a write damages the process as it would without the
  layer. Only beside a value in a template and beside a parameter it is found, as far as the buffer
  of the test reaches.
- A write beside an output inside a mechanism parameter (an IV, a tag, key material). The module
  gets the memory of the test there as well.
- What AddressSanitizer would have said. In a module that is built with it, a read beside an output
  was a report before. Now the copy stands in the middle of a larger piece of memory, so there is
  none. A write there is still found, by the zones.
- Probes that call the module with plain `ctypes` (`_probes/raw_session.py`).

## Checklist before writing "unsound"

- [ ] Did I make every caller buffer honest (mmap) and confirm the crash *disappears*?
- [ ] Is the crash a WRITE/internal-corruption (real) rather than a pure read of my short source?
- [ ] Do I have a *specific* argument that the module behaved correctly?

If you cannot check all three, it is a finding. Report it.
