# Third-Party License Attribution

`pkcs11-check` is licensed under MIT OR Apache-2.0 (see `LICENSE-MIT` and
`LICENSE-APACHE`). This file lists third-party content that pkcs11-check
either bundles in its source distribution or downloads at runtime via
`pkcs11-check fetch-data`, together with each component's license terms.

The fetch CLI displays the same per-source license information before each
download. The list below mirrors the structured fields in
`src/pkcs11_check/testcases/data/sources.toml`, which records the exact pinned
commit for each fetched source; a regression test enforces that the two stay
in sync. Exact commit hashes are intentionally not repeated in this file, since
the fetched data is updated over time and the pin lives in `sources.toml`.

## Generated from a public-domain header

### `latchset/pkcs11-headers` - Public Domain

The PKCS#11 v3.2 C header `pkcs11.h` lives in the source repository at
`third_party/pkcs11-headers/3.2/pkcs11.h`. It is the dev-time input to
`scripts/generate_raw_standard.py`, which produces the ctypes binding modules
(e.g. `pkcs11_check/raw/types_std.py`) that pkcs11-check ships in the wheel.
The header itself is *not* shipped in the installable package (it is excluded
from both the wheel and the sdist); only the generated bindings are
distributed, and the header is public domain.

The header originates from the `public-domain/3.2/` subtree of
[`latchset/pkcs11-headers`](https://github.com/latchset/pkcs11-headers); the
exact source commit is recorded in `third_party/pkcs11-headers/3.2/README.md`.
The file itself opens with `/* This file is in the Public Domain */`, and
the upstream repo records `public-domain/` as its public-domain subtree
(separate from an `unlicensed/` subtree that pkcs11-check does not use).

See also `third_party/pkcs11-headers/3.2/README.md` in the source tree.

## Project-authored overlay

`third_party/pkcs11-overlay/` holds project-authored generator inputs that
`scripts/generate_raw_standard.py` parses after the public-domain header above
(overlay entries win on name collision):

- `mu_additions.h`: the ML-DSA ExternalMu mechanism pair
  (`CKM_ML_DSA_EXTERNAL_MU_GEN = 0x403B`, `CKM_ML_DSA_EXTERNAL_MU = 0x403C`)
  and the `CK_MU_GEN_PARAMS` struct. See the [v3.3 working text](https://github.com/oasis-tcs/pkcs11/blob/b5ecd251d63ec4bb6a73d9677c4099bcd03c18e6/working/doc/spec/ml_dsa.md#L364-L406)
  for the proposed API. The project supplies its own declarations.
- `latchset_3_2_fixes.h`: the `CK_X9_42_MQV_DERIVE_PARAMS` struct with its
  pointer fields spelled `pOtherInfo`/`pPublicData`/`pPublicData2`.

## Bundled test vectors

### `usnistgov/ACVP-Server` - NIST Public Domain (a selection)

`src/pkcs11_check/testcases/data/acvp_selection/` holds a few rows of the ACVP
files, copied by `scripts/select_acvp_vectors.py`. They ship in the wheel and in
the source distribution. Each file names its source files and their commit. The
license terms are those of
[the whole repository](#usnistgovacvp-server---nist-public-domain), quoted below.

## Examples for the tests of pkcs11-check itself

Two files in `tests/data/` hold published examples. They check the software that
pkcs11-check compares a module with. They are in the source distribution and not in
the wheel. Each file names its source, with the commit.

### `microsoft/PQCrypto-LWEKE` - MIT

`tests/data/frodokem_examples.json`: one example for each parameter set of FrodoKEM.

> MIT License. Copyright (c) Microsoft Corporation. All rights reserved.
>
> Permission is hereby granted, free of charge, to any person obtaining a copy of this
> software and associated documentation files (the "Software"), to deal in the Software
> without restriction, including without limitation the rights to use, copy, modify, merge,
> publish, distribute, sublicense, and/or sell copies of the Software, and to permit persons
> to whom the Software is furnished to do so, subject to the following conditions:
>
> The above copyright notice and this permission notice shall be included in all copies or
> substantial portions of the Software.
>
> THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR IMPLIED,
> INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY, FITNESS FOR A PARTICULAR
> PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE
> FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR
> OTHERWISE, ARISING FROM, OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER
> DEALINGS IN THE SOFTWARE.

### IETF drafts of composite ML-KEM and composite ML-DSA - BSD-3-Clause

`tests/data/composite_examples.json`: the examples of
`draft-ietf-lamps-pq-composite-kem-12` and `draft-ietf-lamps-pq-composite-sigs-14`. The IETF
Trust licenses such parts of a draft under the
[Revised BSD License](https://trustee.ietf.org/license-info).

> Copyright (c) 2026 IETF Trust and the persons identified as authors of the code. All rights
> reserved.
>
> Redistribution and use in source and binary forms, with or without modification, are
> permitted provided that the following conditions are met:
>
> - Redistributions of source code must retain the above copyright notice, this list of
>   conditions and the following disclaimer.
> - Redistributions in binary form must reproduce the above copyright notice, this list of
>   conditions and the following disclaimer in the documentation and/or other materials
>   provided with the distribution.
> - Neither the name of Internet Society, IETF or IETF Trust, nor the names of specific
>   contributors, may be used to endorse or promote products derived from this software
>   without specific prior written permission.
>
> THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS" AND ANY EXPRESS
> OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES OF
> MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE
> COPYRIGHT OWNER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL,
> EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF
> SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION)
> HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR
> TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE,
> EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.

## Downloaded at runtime by `pkcs11-check fetch-data`

These archives are not bundled in the wheel. When you run `fetch-data`, each
upstream archive is extracted under `data/<name>/<repo>-<sha>/...`, and the
files referenced below land on disk alongside the test vectors.

### `C2SP/wycheproof` - Apache-2.0

[`C2SP/wycheproof`](https://github.com/C2SP/wycheproof) (pinned commit in
`sources.toml`).

License:
[`LICENSE`](https://github.com/C2SP/wycheproof/blob/HEAD/LICENSE)
- Apache License, Version 2.0.

After fetch the file lands at
`data/wycheproof/wycheproof-<commit>/LICENSE`.

### `C2SP/CCTV` - mixed (BSD-3-Clause and BSD-1-Clause)

[`C2SP/CCTV`](https://github.com/C2SP/CCTV) (pinned commit in `sources.toml`).

The CCTV repository does **not** carry a single top-level `LICENSE` file.
pkcs11-check uses six subdirectories from this archive (`ed25519/`,
`ML-DSA/`, `ML-KEM/`, `RFC6979/`, `jq255/`, `keygen/`):

| Subdirectory | License | Record |
|---|---|---|
| `ed25519/` | BSD-3-Clause | [`ed25519/LICENSE`](https://github.com/C2SP/CCTV/blob/HEAD/ed25519/LICENSE) (Google LLC / Filippo Valsorda) |
| `ML-DSA/`, `ML-KEM/`, `RFC6979/`, `jq255/`, `keygen/` | BSD 1-Clause (C2SP umbrella, see below) | no per-subdir LICENSE file at the pinned commit |

C2SP's central spec repository
[`C2SP/C2SP`](https://github.com/C2SP/C2SP) states in its README:

> All C2SP specifications are licensed under CC BY 4.0. All code and data
> in this repository is licensed under the BSD 1-Clause License.

The literal scope is `C2SP/C2SP`. We apply that statement to the unlicensed
subdirectories of `C2SP/CCTV` as the most honest reading of upstream intent
since the same maintainers operate both repositories. The BSD-1-Clause text
itself lives at
[`.github/LICENSE-BSD-1-CLAUSE`](https://github.com/C2SP/C2SP/blob/main/.github/LICENSE-BSD-1-CLAUSE)
in `C2SP/C2SP`.

After fetch, `ed25519/LICENSE` lands at
`data/cctv/CCTV-<commit>/ed25519/LICENSE`.

### `usnistgov/ACVP-Server` - NIST Public Domain

[`usnistgov/ACVP-Server`](https://github.com/usnistgov/ACVP-Server) (pinned
commit in `sources.toml`).

The ACVP-Server repository carries **no** dedicated `LICENSE` file. License
terms are embedded in
[`README.md`](https://github.com/usnistgov/ACVP-Server/blob/HEAD/README.md):

> NIST-developed software is provided by NIST as a public service. You may
> use, copy, and distribute copies of the software in any medium, provided
> that you keep intact this entire notice. […] The software developed by
> NIST employees is not subject to copyright protection within the United
> States.

SPDX has no standard identifier for this NIST wording; we use
`LicenseRef-NIST-PD` for machine-readable purposes.

After fetch the README lands at `data/acvp/ACVP-Server-<commit>/README.md`.

### `C2SP/x509-limbo` - Apache-2.0

[`C2SP/x509-limbo`](https://github.com/C2SP/x509-limbo) (pinned commit in
`sources.toml`).

License:
[`LICENSE`](https://github.com/C2SP/x509-limbo/blob/HEAD/LICENSE)
- Apache License, Version 2.0.

After fetch the file lands at
`data/x509-limbo/x509-limbo-<commit>/LICENSE`.

### OASIS PKCS#11 Profiles v3.2 - OASIS terms

The archive of the [OASIS PKCS#11 Profiles](https://docs.oasis-open.org/pkcs11/pkcs11-profiles/v3.2/os/pkcs11-profiles-v3.2-os.html)
standard, fetched only by `pkcs11-check fetch-data pkcs11-profiles` (URL and SHA-256 in
`src/pkcs11_check/scenario/source.py`).

Copyright (c) OASIS Open. The notices are in the documents of the archive, which is kept
unchanged in `data/pkcs11-profiles/`. See also the
[OASIS IPR Policy](https://www.oasis-open.org/policies-guidelines/ipr/). No file of it is in
this repository or in the package.

## Notes

- Container-based interoperability runs use real third-party PKCS#11
  providers (see `docs/docker-examples.md`). Those provider projects,
  base images, distro packages, and their dependencies are governed by their
  own upstream license terms; they are not bundled into pkcs11-check's Python
  package, source-generated bindings, or application code.
- No upstream `NOTICE` files exist at any of the pinned commits, so
  Apache-2.0 §4(d) does not impose a propagation requirement on pkcs11-check.
- Python runtime dependencies (typer, rich, pydantic, pytest, etc.) are
  not listed here. Their licenses are recorded in each package's `dist-info`
  metadata installed alongside pkcs11-check.
- To audit attribution drift, run `pytest tests/test_release_hygiene.py`
  and `pkcs11-check fetch-data --status`.
