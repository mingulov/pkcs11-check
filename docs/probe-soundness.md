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
  `observe_hostile_caller_robustness` - crash, hang, clean return, or bare
  exit code all land as a non-normative `EXTENDED` robustness note (a pass),
  never a conformance or security finding. The only loud path is a
  Python-traceback child exit, which is a probe bug (`AssertionError`).
  The real buffer is small, but larger than any result: a module that only writes
  its result must not damage the memory of the probe. If the child crashes after the
  call has returned, the note says so.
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
into the memory of the test process, and a later test would pay for that. Reads have one, see the
end of this page.

A copy must never change what the module gets or what the test sees. So only plain shapes are
copied: numbers, lists of numbers, structures and buffers without pointers, and the values of
attributes. If anything about a call is not known for certain, the module gets the arguments of the
test as they are, and nothing about this call is checked. `red_zones.left_out()` counts these calls
and says why, and [`call_checks.observe()`](../src/pkcs11_check/raw/README.md#memory-checks-of-one-call)
tells it for each call:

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
are compared. No report shows these numbers, so give a new test arrays and structures of `ctypes`
where you can: a cast of `byref()` or of `bytes` keeps no reference to the memory.
`tests/test_unusual_shapes_of_calls.py` and `tests/test_overlapping_arguments.py` make such calls
twice, with and without the call layer, and compare all of the memory.

The text of a finding has sizes and positions and never the bytes. For a PIN it has no size either.

What it cannot see:

- Reading beside an output. Of data and parameters it is found, see below.
- A write that is farther away than a zone. A write farther behind may hit the memory of the
  process, as before.
- Without `watch_memory`, or where that is not possible: a write beside what only goes to the module
  (data, a PIN, a signature). It has no zones: the module gets the memory of the test, and such a
  write damages the process as it would without the layer. Only beside a value in a template and
  beside a parameter it is found, as far as the buffer of the test reaches. With `watch_memory` it
  is found beside each of them, see below.
- A write beside an output inside a mechanism parameter (an IV, a tag, key material). The module
  gets the memory of the test there as well.
- What AddressSanitizer would have said. In a module that is built with it, a read beside an output
  was a report before. Now the copy stands in the middle of a larger piece of memory, so there is
  none. A write there is still found, by the zones. With `watch_memory` data is a copy as well, and
  a read beside it is found by the pages below: behind it in seven of eight calls, in front of it in
  one of eight. For a run in which the sanitizer has to see data, set `watch_memory` to `false`.
- Probes that call the module with plain `ctypes` (`_probes/raw_session.py`).

## Checklist before writing "unsound"

- [ ] Did I make every caller buffer honest (mmap) and confirm the crash *disappears*?
- [ ] Is the crash a WRITE/internal-corruption (real) rather than a pure read of my short source?
- [ ] Do I have a *specific* argument that the module behaved correctly?

If you cannot check all three, it is a finding. Report it.

## Reads beside a buffer: pages that nobody may touch

`raw/forbidden_pages.py` has memory for the arguments of a call, in which a buffer ends directly in
front of a page that has never been used, or starts directly behind one. After the call the kernel
tells (`mincore`) whether that page is in use now. No signal handler is installed, so a crash of the
module ends exactly as without this. How far behind the buffer a read was is not known, only that it
was in the next page.

The call layer puts everything there that a call only reads: data, PINs, labels, templates and each
value in them, mechanism parameters and what they point to. A read beside one of them fails the test
that made the call, as `self_contradiction`, one step less severe than a write, and the finding
names the function, the argument or field, and the side. The result of the test itself stays. An
output is not there: it can share its memory with another argument, and to give both of them one
copy is not worth it. Seven of eight buffers stand in front of such a page and one behind it. Which
one that is follows from the name of the test and the number of the call in it, so it is the same in
a repeat. Vectors make the same kind of object thousands of times, and each page costs time. So from
the ninth template with the same attributes and lengths on, one of four values stands beside such a
page and the others share one. A test that is repeated alone has its first templates in full again.

A write beside one of them is found at both sides in every call, and is as severe as one beside an
output. In the next page it is seen like a read. The rest of the buffer's own page, and the gap
between two values that share a page, had only zeros before the call and are compared after it.

A module that copies whole blocks of 16 bytes and so reads over the end of the data is found too,
and that is right: the application may have no memory there. Reads of whole blocks that stay in the
same page, as `strlen` of the C library makes them, are not.

A structure in such memory is a copy, and its pointers lead to copies. A wrong pointer there would
send wrong data to the module, so nothing is guessed: `raw/pointer_fields.py` lists for each pointer
where its length is, and a meta-test fails for a new one. A pointer stays as the test made it if the
declared length is more than there is, if the memory is not known, or if the field may be an output.
A pointer that is not aligned stays as well: a test sends it on purpose. If the memory of the test is
aligned and is a number or a structure, the copy is aligned too. With a declared length that is not
a multiple of that, a few bytes are then between the copy and the page, and a read there is not
seen.

A page that has only zeros and belongs to the process now was either cleared or locked in memory
(`mlock`), and the kernel does not say which. A module that rounds a length up to whole pages locks
one page too many, and that is no fault. So there is no finding, only a count in
`red_zones.left_out()`. Zeros that a module writes behind its data are therefore not seen. Behind an
output they are.

It works on Linux, if `/proc` can be read. Elsewhere the run says once at its end that it did not
look for reads and writes beside data and for later uses. Set `watch_memory`
(`P11TEST_WATCH_MEMORY`) to `false` to do without it, for example to see whether a result comes from
the other addresses. The text of such a finding names the setting. Writes beside an output are
watched in any case. If the system refuses `mincore`, `/proc/self/pagemap` or more memory during the
run, the process goes on without this, and the end of the run says that as well.
`/proc/self/pagemap` is opened before the first call: a module may close its process to others
(`PR_SET_DUMPABLE`), and could not be watched after that.

### Another process reads the memory

A process with enough rights can read all the memory of a test process, and its reads look like
those of the module. On the Linux runners of GitHub a program of GitHub does that (`provjobd`, which
runs as root). It starts when a process asks for a block of 1 GiB or more, as some tests here and
some modules do. GitHub does not say why.

- Such a reader goes over whole blocks of memory, from one end to the other. A module that reads
  beside its data does not. So this is no finding, and a real read beside a buffer still is one.
- In the call in which it happened, a read by the module could be hidden. So the check `neighbours`
  of that call is `partly` and not `done` (`raw/call_checks.py`).
- After its first block of 1 GiB or more, a test process waits 50 milliseconds. Then the reader of
  GitHub is ready before the call that gets this block.
- The end of the run says that another process read the memory.

A reader that stops in the middle of a block, or reads only single pages, cannot be told from the
module. If such a finding makes no sense, run the test on another machine, or set `watch_reads`
(`P11TEST_WATCH_READS`) to `false`. Then only reads are no findings: writes beside the data, writes
after the call and output that was not written are still found.

What the check cannot see:

- A read in the rest of the page of the buffer itself, on the other side of it.
- A read beside an output.
- An access beside data of more than 64 KiB, which stays in the memory of the test.
- Zeros written beside data, a template or a parameter.
- An access beside the IV of GCM when it encrypts or signs (AES-GMAC), and a later use of it. No
  standard says that a token puts its own IV there, but some do, and some do it only in `C_Encrypt`.
  So the module gets the memory of the test. When it decrypts, both are found. If the declared length
  of that IV is 0, the same goes for the whole parameter.
- An access beside the mechanism in `C_UnwrapKey`, `C_UnwrapKeyAuthenticated` and
  `C_DecapsulateKey`: the module may change it, so it is an output.
- Accesses in a call that an exception has ended, for example the time limit of the test.
- Everything that is left alone above: lies about a length, asynchronous sessions, parameters of
  vendors, plain `ctypes` calls.
- If threads make calls at the same time, a thread of the module that reads for another call.

### Pages that end the process

Three things stay unseen there: a read beside an *output*, a write that puts the same value back, and
on macOS and Windows every read beside an input. `security/test_mapped_memory.py` makes them visible in
a helper process, one for each function (digest, sign, verify, encrypt, decrypt). It makes the same
request in ordinary memory first and then with its data

- at an odd address,
- directly in front of a page without access, and directly behind one,
- in a read-only page (input only).

A crash, an error, another output or a changed input is a finding, because the same request worked
just before. Each request is announced, so a crash names the mechanism and the place of the data.

Last comes an input and an output that are two mappings of the same memory. The standard allows the same
*location* for both, and a module cannot see that two addresses are one location. So this is only a note
in the report, also if the process crashes.

| System | How the pages are closed | What a touch is |
|---|---|---|
| Linux | `mprotect` | SIGSEGV |
| macOS | `mprotect` | SIGBUS or SIGSEGV |
| Windows | `VirtualProtect` | an access violation, which ctypes turns into an OSError |

If the system refuses such pages, the test is skipped and says so. The regions have a few pages, far
below the size that the other process of the section above reads.

## Output that was reported and not written

A module that returns `CKR_OK` with a length and leaves the buffer as it was hands old data to the
application. Zeros or the result of an earlier call can even look right. So, with `watch_memory`, an
output buffer and each value in `C_GetAttributeValue` has a pattern in it before the call, another
one each time. "That cryptographic output is placed there, and CKR_OK is returned" (section 5.2), so
the pattern may not be in the reported output. If eight bytes in a row still have it, at the end or
anywhere else, or all bytes of an output of four to seven, the test fails as `self_contradiction`.
By accident that happens in one of 2^64 places, or in one of 2^32 such short outputs. If the test
has failed because of the same call already, for example the check of
`test_output_fields_written.py`, the text goes to that finding instead of a second one.

The test sees its own bytes again where the module wrote nothing, and after an error too. Only a gap
of one or two bytes between others that it wrote behind its output or before an error keeps the
pattern: these could be written ones that are equal to it. A module may use the whole buffer for its
work. Left as they are: everything that has no copy (see above), outputs of less than four bytes or
more than 1 MiB, and what a decryption returns: the tests know the right plaintext, and after an
error not one byte may be missing that the module gives away. In the other functions a byte that is
written behind the reported output, or before an error, can be equal to the pattern. If it is the
last one there, in one of 256 cases, the test does not see it. If a module leaves out fewer than
eight bytes in a row of its output, the test gets the pattern there and there is no finding of this
kind: a byte of a right output can be equal to the pattern. The pattern has no 0 and no 255, so
memory that a module has cleared is always seen. Single numbers and structures have no pattern: what
they must have is for the tests to say.

## Memory that is used after the call

An application may free a buffer, or use it for something else, as soon as the function returns. Of
memory that is still in use the standard speaks only for asynchronous operations: "Callers must
ensure that the buffer passed into the original function remains available to the module for the
duration of the operation" (section 5.21.1), and after `C_CloseSession`, `C_CloseAllSessions` and
`C_SessionCancel` "the caller should free any memory passed into functions that returned
CKR_PENDING" (sections 5.6.2, 5.6.3 and 5.6.5). So the copies that a call got are gone when it
returns, and what the module finds at an old address are zeros. That holds for everything that a
call only reads. A later write to an output is not found. The pages stay under watch until other
calls need them, which is some twenty calls later. A read there fails the test as
`self_contradiction`, a write is as severe as one beside a buffer. The finding names the call that
got the buffer and, if there is one, the call after which the use was seen. There is no look after a
function that reads no data, like `C_DestroyObject`, so it can have been in one of those just
before.

The module gets the memory of the application itself, and nobody looks at it later, where the
standard lets it use that memory or does not say. `_USED_LATER` and `LeftOut` in
`raw/argument_roles.py`, and `_WRITTEN` in `raw/red_zones.py`, have the list:

- All calls in a session with `CKF_ASYNC_SESSION`, and everything a call got that returned
  `CKR_PENDING` (section 5.6.2, above).
- The buffer of `C_AsyncJoin`: "pData is a pointer to a buffer to contain the result once the
  function has completed" (section 5.21.3).
- `pInitArgs` of `C_Initialize`: "a CK_C_INITIALIZE_ARGS structure containing information on how the
  library should deal with multi-threaded access" (section 5.4.1). For how long is not said, and
  `pReserved` belongs to the vendor.
- `pApplication` of `C_OpenSession`: "an application-defined pointer to be passed to the notification
  callback" (section 5.6.1).
- The parameter of a message in parts: "Set pTag to hold the tag data returned from C_EncryptMessage
  or the final C_EncryptMessageNext", "Set the tag data pTag in the parameter block before
  C_DecryptMessage or the final C_DecryptMessageNext" (section 6.13.2), and for signatures "pParameter
  may be either an input or an output parameter" (section 5.14.3).
- The fields of a mechanism parameter that receive something, for example the IV and the tag of a
  message, key material, and the output of a PRF.
