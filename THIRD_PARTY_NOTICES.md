# Third-Party Notices

`s7commplus-rs` is dual-licensed under `Apache-2.0 OR MIT` and contains zero
GPL/LGPL code or binaries. Portions of the V1 SessionKey / V3 CSI wire protocol
implementation (`src/session_key/`, `src/keyed.rs`, `src/legitimation.rs`),
symbolic tree/datatype codecs (`src/browse.rs`, `src/catalog.rs`, `src/values.rs`),
and conformance test fixtures (`tests/fixtures/session_key_vectors.json`,
`tests/fixtures/browse_alltypes_std.json`) incorporate algorithms, wire
conventions, and test vectors adapted from the MIT-licensed projects below.

Their original copyright and permission notices are reproduced verbatim below
in full compliance with the MIT License.

---

## 1. `s7commplus-rust`

- Upstream: <https://github.com/gijzelaerr/s7commplus-rust>
- License: MIT
- Scope: Wire codec conformance hardening (`s7commplus-lean` invariants),
  TLS X25519 / `CaOrListed` / `EXPERIMENTAL_OMS` legitimation details,
  V3 HMAC multi-fragment verification, symbolic TypeInfo browsing & `WriteForm`
  rules, and conformance test fixtures (`session_key_vectors.json`,
  `browse_alltypes_std.json`).

```text
MIT License

Copyright (c) 2026 Gijs Molenaar

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```

---

## 2. `HarpoS7`

- Upstream: <https://github.com/bonk-dev/HarpoS7>
- License: MIT
- Scope: V1 SessionKey / V3 CSI cryptographic primitives (`src/session_key/`):
  PRESENT-80 with Siemens key-schedule deviations, `GF(2^160 - 47)` Montgomery
  ladder, `GF(2)[x]` checksum, 13-round challenge fingerprinting, PLCSIM
  NIST P-256 ECIES + `AesGcm24`, and bundled controller public keys.

```text
MIT License

Copyright © 2024 bonk

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the “Software”), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED “AS IS”, WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```
