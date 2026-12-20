# Positive disposable characterization inputs

These probes are outside ordinary conformance and ordinary characterization.
They need the separately reviewed disposable-software admission path and the
fixture-owned session. The runner may use configured USER authentication.
The cases use no ambient key, token object or data from prior reports. Test-owned objects request
CKA_TOKEN=false; one probe never adopts a pre-existing public-key handle.
No test-only key byte, output, signature, data buffer or handle goes into a
characterization property.

* AES ECB, CBC and GCM use the exact bundled mechanism vectors. Encrypt and
  decrypt test independent known bytes, not a provider's own round-trip.
* CTS uses the pre-existing fixed 32/33-byte independent CBC-CS oracles at each
  width, with no width fallback. A 3-bit mask uses CS1=1, CS2=2 and CS3=4.
  A type is reported only when both outputs identify the same unique variant.
* HMAC uses RFC 4231 test case 1 input and the host standard-library answer.
  Short tags test exact valid parameters. One separate sequence uses one
  session key and asks for 48, 24 and 48 bytes in that order; isolated
  success is not a successful sequence.
* public_signatures.json has schema version 1. Its Ed25519 row uses RFC 8032
  section 7.1 TEST 1. Context and prehash controls use the exact positive
  [RFC 8032 sections 7.2-7.5](https://www.rfc-editor.org/rfc/rfc8032.html#section-7.2)
  public keys, messages, contexts and signatures. No test private key from
  that RFC is bundled. These rows use the RFC 8032 curve name and raw point
  with explicit EdDSA parameters, not the RFC 8410 pure-mode OID. Prehash
  cases pass the original message and let the mechanism hash it. The two
  equal-length Ed25519ctx contexts have separate public fixture IDs.
  The legacy DSA row uses the public domain parameters, public key and
  SHA-1 "sample" signature from [RFC 6979 A.2.1](https://www.rfc-editor.org/rfc/rfc6979.html#appendix-A.2.1).
  It pairs the same public signature against the fixed SHA-1 digest and the
  original message. This is a legacy interoperability control.
  The other fixed public rows were generated and
  independently verified by the host cryptography library, with ephemeral
  test private keys never saved. All bundled rows contain only the fields
  needed to reproduce public verification. ECDSA and RSA-PSS digest-vs-message
  cases use the same fixed outside signature and public key. EdDSA import
  encoding and mechanism parameters are explicit, not negotiated by fallback.
  ML-DSA context and parameter sets are distinct observations.
* The RSA-2048/SHA-256/MGF1-SHA256/32-byte salt controls use one ephemeral
  host key and fixed 0-, 5-, and 245-byte public messages. The 245-byte
  input is a representative longer sample, not a PSS limit: PSS hashes
  the message before encoding, and the modulus constrains the encoded
  hash/salt block ([RFC 8017 §9.1.1](https://www.rfc-editor.org/rfc/rfc8017.html#section-9.1.1)).
  Each signature has separate held message and prehashed verify cases.
  In the prehashed case the reported input length is 32 bytes; the public
  oracle ID names the original message sample. No signing test or private
  key is shipped with these controls.

Every result is scoped to the exact case and setup. Mechanism advertisement,
key-import refusal, mechanism-init rejection, terminal rejection, wrong output,
and missing evidence are separate. No per-provider behavior or continuous
parameter range is represented by these fixtures.

The optional workflow slice also includes:
* RSA-PSS and ECDSA SHA-3 signing in both message and host-digest shapes, plus
  Ed25519/Ed448 signing. Each uses an ephemeral host test key and independently
  verifies returned signatures in the host, never through the module under test.
* One pure ML-DSA-65 Sign case uses a fresh host-generated test seed and one
  fixed nonempty public context. It imports the session signing key via
  `CKA_SEED`, never as an expanded `CKA_VALUE`. The
  [PKCS #11 v3.2 specification](https://docs.oasis-open.org/pkcs11/pkcs11-spec/v3.2/pkcs11-spec-v3.2.pdf#page=450)
  permits tokens to reject a seed-only template. Such a rejection is only an
  import result, not a result for Sign. The
  [host verifier](https://cryptography.io/en/51.0.0/hazmat/primitives/asymmetric/mldsa/)
  checks the exact returned signature against the same message and context;
  no module Verify or fallback is used. Observation records omit seed and
  signature bytes; this case does not cover other parameter sets or contexts.
* RFC 3394 AES wrap and independent external-vector unwrap, full-width SHA-256
  derivation, and P-256 ECDH (CKD_NULL, uncompressed peer point, full output).
  Unwrap and derivation check the resulting opaque key by using public AES
  input and comparing against an independently computed answer; they never
  read CKA_VALUE. If this effect cannot be collected, primary operation
  completion and missing independent effect remain separate.
* [SP 800-108 Counter](https://csrc.nist.gov/pubs/sp/800/108/r1/upd1/final):
  one fixed public HMAC-SHA256 sample requests a sensitive, nonextractable
  session AES-128 key and uses the returned handle on a public AES-ECB block.
  The expected block was computed separately on the host. It checks the
  composed effect, not the derived key bytes, extraction resistance, or
  which step caused a wrong block. Import, derive and AES effect may be
  refused separately; no setup begins unless both mechanisms are advertised.
* AES session-key generation at 128/192/256 bits with public attribute
  readback only. These observations describe what the module claims about the
  test object, not extraction resistance or proof of destruction. Cleanup of
  owned handles is separately measured by the ordinary fixture teardown.

`public_rsa_legacy.json` contains only the message, RSA public integers and
fixed positive signatures for the two X9.31 and one RIPEMD-160 verification
case. The key was generated temporarily with OpenSSL 3.5.10 and discarded.
For each digest/padding pair (SHA-256/X9.31, SHA-1/X9.31 and RIPEMD-160/PKCS1),
the input was prepared by `openssl dgst -DIGEST -binary`; `openssl pkeyutl
-sign -pkeyopt digest:DIGEST -pkeyopt rsa_padding_mode:PADDING` produced the
signature and `pkeyutl -verify -pubin` confirmed it with the same options.
The module receives digest plus trailer ID for raw X9.31 and the original
message for the two combined mechanisms. These are legacy interoperability
controls, not algorithm recommendations.
