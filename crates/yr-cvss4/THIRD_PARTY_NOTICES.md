# Third-Party Notices

## FIRSTdotorg/cvss-v4-calculator

`yr-cvss4` derives its CVSS v4.0 MacroVector lookup table (`src/tables.rs`),
maximum severity depth constants, highest-severity vector compositions, and
scoring algorithm structure from the official FIRST.org CVSS v4.0 reference
calculator:

- Repository: https://github.com/FIRSTdotorg/cvss-v4-calculator
- Pinned Commit SHA: `c5b0d409ae9f57c44264c6ce5f27d89298e1d32a`
- License: BSD-2-Clause

### License Text (BSD-2-Clause)

```text
Copyright (c) 2023 FIRST.ORG, Inc., Red Hat, and contributors

Redistribution and use in source and binary forms, with or without
modification, are permitted provided that the following conditions are met:

1. Redistributions of source code must retain the above copyright notice, this
   list of conditions and the following disclaimer.

2. Redistributions in binary form must reproduce the above copyright notice,
   this list of conditions and the following disclaimer in the documentation
   and/or other materials provided with the distribution.

THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS"
AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE
DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDER OR CONTRIBUTORS BE LIABLE
FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR
SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER
CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY,
OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE
OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
```

## FIRST.org CVSS v4.0 Specification Notice

CVSS is a trademark of FIRST.ORG, Inc. In accordance with FIRST.org CVSS v4.0
guidelines, `yr-cvss4` always outputs the numeric score together with its
canonical CVSS v4.0 vector string and nomenclature (`CVSS-B`, `CVSS-BT`,
`CVSS-BE`, `CVSS-BTE`).
