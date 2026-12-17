# Third-Party Notices

SpecBank (`specbank` and `specbank-ffi`) is licensed under the MIT License (see `LICENSE`).
Prebuilt release binaries statically link third-party Rust crates from `Cargo.lock`.
The table below is generated directly from `cargo metadata --locked` and enumerates all
transitive third-party packages with their link scope (`runtime`, `proc-macro`, or `build`)
and normalized SPDX 2.1 license expressions.

Legacy Cargo slash-syntax manifests normalized to SPDX `OR`: `fnv 1.0.7` (Cargo manifest: `Apache-2.0 / MIT` -> SPDX `Apache-2.0 OR MIT`), `rustc-demangle 0.1.28` (Cargo manifest: `MIT/Apache-2.0` -> SPDX `MIT OR Apache-2.0`), `version_check 0.9.5` (Cargo manifest: `MIT/Apache-2.0` -> SPDX `MIT OR Apache-2.0`).

## License Summary (Normalized SPDX)

- `MIT OR Apache-2.0`: 59 crate(s)
- `Apache-2.0 WITH LLVM-exception`: 27 crate(s)
- `Apache-2.0 OR MIT`: 7 crate(s)
- `Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT`: 7 crate(s)
- `MIT`: 4 crate(s)
- `Unlicense OR MIT`: 3 crate(s)
- `(MIT OR Apache-2.0) AND Unicode-3.0`: 1 crate(s)
- `BSD-2-Clause OR MIT OR Apache-2.0`: 1 crate(s)
- `Zlib`: 1 crate(s)

## Third-Party Crates (Cargo.lock)

| Crate | Version | Scope | License (SPDX) | Source |
|---|---|---|---|---|
| addr2line | 0.26.1 | runtime | Apache-2.0 OR MIT | <https://github.com/gimli-rs/addr2line> |
| allocator-api2 | 0.2.22 | runtime | MIT OR Apache-2.0 | <https://github.com/zakarumych/allocator-api2> |
| anyhow | 1.0.105 | runtime | MIT OR Apache-2.0 | <https://github.com/dtolnay/anyhow> |
| arbitrary | 1.5.0 | runtime | MIT OR Apache-2.0 | <https://github.com/rust-fuzz/arbitrary/> |
| async-trait | 0.1.92 | proc-macro | MIT OR Apache-2.0 | <https://github.com/dtolnay/async-trait> |
| bitflags | 2.13.2 | runtime | MIT OR Apache-2.0 | <https://github.com/bitflags/bitflags> |
| block-buffer | 0.10.4 | runtime | MIT OR Apache-2.0 | <https://github.com/RustCrypto/utils> |
| bumpalo | 3.20.4 | runtime | MIT OR Apache-2.0 | <https://github.com/fitzgen/bumpalo> |
| cc | 1.14.0 | build | MIT OR Apache-2.0 | <https://github.com/rust-lang/cc-rs> |
| cfg-if | 1.0.5 | runtime | MIT OR Apache-2.0 | <https://github.com/rust-lang/cfg-if> |
| cobs | 0.3.0 | runtime | MIT OR Apache-2.0 | <https://github.com/jamesmunns/cobs.rs> |
| cpp_demangle | 0.5.1 | runtime | MIT OR Apache-2.0 | <https://github.com/gimli-rs/cpp_demangle> |
| cpufeatures | 0.2.17 | runtime | MIT OR Apache-2.0 | <https://github.com/RustCrypto/utils> |
| cranelift-assembler-x64 | 0.138.1 | runtime | Apache-2.0 WITH LLVM-exception |  |
| cranelift-assembler-x64-meta | 0.138.1 | build | Apache-2.0 WITH LLVM-exception |  |
| cranelift-bforest | 0.138.1 | runtime | Apache-2.0 WITH LLVM-exception | <https://github.com/bytecodealliance/wasmtime> |
| cranelift-bitset | 0.138.1 | runtime | Apache-2.0 WITH LLVM-exception | <https://github.com/bytecodealliance/wasmtime> |
| cranelift-codegen | 0.138.1 | runtime | Apache-2.0 WITH LLVM-exception | <https://github.com/bytecodealliance/wasmtime> |
| cranelift-codegen-meta | 0.138.1 | build | Apache-2.0 WITH LLVM-exception | <https://github.com/bytecodealliance/wasmtime> |
| cranelift-codegen-shared | 0.138.1 | runtime | Apache-2.0 WITH LLVM-exception | <https://github.com/bytecodealliance/wasmtime> |
| cranelift-control | 0.138.1 | runtime | Apache-2.0 WITH LLVM-exception | <https://github.com/bytecodealliance/wasmtime> |
| cranelift-entity | 0.138.1 | runtime | Apache-2.0 WITH LLVM-exception | <https://github.com/bytecodealliance/wasmtime> |
| cranelift-frontend | 0.138.1 | runtime | Apache-2.0 WITH LLVM-exception | <https://github.com/bytecodealliance/wasmtime> |
| cranelift-isle | 0.138.1 | build | Apache-2.0 WITH LLVM-exception | <https://github.com/bytecodealliance/wasmtime/tree/main/cranelift/isle> |
| cranelift-native | 0.138.1 | runtime | Apache-2.0 WITH LLVM-exception | <https://github.com/bytecodealliance/wasmtime> |
| cranelift-srcgen | 0.138.1 | build | Apache-2.0 WITH LLVM-exception | <https://github.com/bytecodealliance/wasmtime> |
| crc32fast | 1.5.6 | runtime | MIT OR Apache-2.0 | <https://github.com/srijs/rust-crc32fast> |
| crypto-common | 0.1.7 | runtime | MIT OR Apache-2.0 | <https://github.com/RustCrypto/traits> |
| digest | 0.10.7 | runtime | MIT OR Apache-2.0 | <https://github.com/RustCrypto/traits> |
| either | 1.19.0 | runtime | MIT OR Apache-2.0 | <https://github.com/rayon-rs/either> |
| embedded-io | 0.4.0 | runtime | MIT OR Apache-2.0 | <https://github.com/embassy-rs/embedded-io> |
| embedded-io | 0.6.1 | runtime | MIT OR Apache-2.0 | <https://github.com/rust-embedded/embedded-hal> |
| equivalent | 1.0.3 | runtime | Apache-2.0 OR MIT | <https://github.com/indexmap-rs/equivalent> |
| errno | 0.3.15 | runtime | MIT OR Apache-2.0 | <https://github.com/lambda-fairy/rust-errno> |
| find-msvc-tools | 0.1.18 | build | MIT OR Apache-2.0 | <https://github.com/rust-lang/cc-rs> |
| fnv | 1.0.7 | runtime | Apache-2.0 OR MIT | <https://github.com/servo/rust-fnv> |
| foldhash | 0.2.0 | runtime | Zlib | <https://github.com/orlp/foldhash> |
| futures | 0.3.34 | runtime | MIT OR Apache-2.0 | <https://github.com/rust-lang/futures-rs> |
| futures-channel | 0.3.34 | runtime | MIT OR Apache-2.0 | <https://github.com/rust-lang/futures-rs> |
| futures-core | 0.3.34 | runtime | MIT OR Apache-2.0 | <https://github.com/rust-lang/futures-rs> |
| futures-io | 0.3.34 | runtime | MIT OR Apache-2.0 | <https://github.com/rust-lang/futures-rs> |
| futures-sink | 0.3.34 | runtime | MIT OR Apache-2.0 | <https://github.com/rust-lang/futures-rs> |
| futures-task | 0.3.34 | runtime | MIT OR Apache-2.0 | <https://github.com/rust-lang/futures-rs> |
| futures-util | 0.3.34 | runtime | MIT OR Apache-2.0 | <https://github.com/rust-lang/futures-rs> |
| generic-array | 0.14.7 | runtime | MIT | <https://github.com/fizyk20/generic-array.git> |
| gimli | 0.33.0 | runtime | MIT OR Apache-2.0 | <https://github.com/gimli-rs/gimli> |
| hashbrown | 0.16.1 | runtime | MIT OR Apache-2.0 | <https://github.com/rust-lang/hashbrown> |
| hashbrown | 0.17.2 | runtime | MIT OR Apache-2.0 | <https://github.com/rust-lang/hashbrown> |
| heck | 0.5.0 | build | MIT OR Apache-2.0 | <https://github.com/withoutboats/heck> |
| indexmap | 2.15.0 | runtime | Apache-2.0 OR MIT | <https://github.com/indexmap-rs/indexmap> |
| itertools | 0.14.0 | runtime | MIT OR Apache-2.0 | <https://github.com/rust-itertools/itertools> |
| itoa | 1.0.19 | runtime | MIT OR Apache-2.0 | <https://github.com/dtolnay/itoa> |
| leb128fmt | 0.1.0 | runtime | MIT OR Apache-2.0 | <https://github.com/bluk/leb128fmt> |
| libc | 0.2.191 | runtime | MIT OR Apache-2.0 | <https://github.com/rust-lang/libc> |
| libm | 0.2.16 | runtime | MIT | <https://github.com/rust-lang/compiler-builtins> |
| linux-raw-sys | 0.12.1 | runtime | Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT | <https://github.com/sunfishcode/linux-raw-sys> |
| log | 0.4.35 | runtime | MIT OR Apache-2.0 | <https://github.com/rust-lang/log> |
| mach2 | 0.6.0 | runtime | BSD-2-Clause OR MIT OR Apache-2.0 | <https://github.com/JohnTitor/mach2> |
| memchr | 2.8.4 | runtime | Unlicense OR MIT | <https://github.com/BurntSushi/memchr> |
| memfd | 0.6.6 | runtime | MIT OR Apache-2.0 | <https://github.com/lucab/memfd-rs> |
| object | 0.40.0 | runtime | Apache-2.0 OR MIT | <https://github.com/gimli-rs/object> |
| once_cell | 1.21.4 | runtime | MIT OR Apache-2.0 | <https://github.com/matklad/once_cell> |
| pin-project-lite | 0.2.19 | runtime | Apache-2.0 OR MIT | <https://github.com/taiki-e/pin-project-lite> |
| postcard | 1.2.0 | runtime | MIT OR Apache-2.0 | <https://github.com/jamesmunns/postcard> |
| proc-macro2 | 1.0.107 | build | MIT OR Apache-2.0 | <https://github.com/dtolnay/proc-macro2> |
| pulley-interpreter | 51.0.1 | runtime | Apache-2.0 WITH LLVM-exception | <https://github.com/bytecodealliance/wasmtime/tree/main/pulley> |
| pulley-macros | 51.0.1 | proc-macro | Apache-2.0 WITH LLVM-exception | <https://github.com/bytecodealliance/wasmtime/tree/main/pulley/macros> |
| quote | 1.0.47 | build | MIT OR Apache-2.0 | <https://github.com/dtolnay/quote> |
| regalloc2 | 0.15.4 | runtime | Apache-2.0 WITH LLVM-exception | <https://github.com/bytecodealliance/regalloc2> |
| rustc-demangle | 0.1.28 | runtime | MIT OR Apache-2.0 | <https://github.com/rust-lang/rustc-demangle> |
| rustc-hash | 2.1.5 | runtime | Apache-2.0 OR MIT | <https://github.com/rust-lang/rustc-hash> |
| rustix | 1.1.6 | runtime | Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT | <https://github.com/bytecodealliance/rustix> |
| semver | 1.0.28 | runtime | MIT OR Apache-2.0 | <https://github.com/dtolnay/semver> |
| serde | 1.0.230 | runtime | MIT OR Apache-2.0 | <https://github.com/serde-rs/serde> |
| serde_core | 1.0.230 | runtime | MIT OR Apache-2.0 | <https://github.com/serde-rs/serde> |
| serde_derive | 1.0.230 | proc-macro | MIT OR Apache-2.0 | <https://github.com/serde-rs/serde> |
| serde_json | 1.0.157 | runtime | MIT OR Apache-2.0 | <https://github.com/serde-rs/json> |
| sha2 | 0.10.9 | runtime | MIT OR Apache-2.0 | <https://github.com/RustCrypto/hashes> |
| shlex | 2.0.1 | build | MIT OR Apache-2.0 | <https://github.com/comex/rust-shlex> |
| slab | 0.4.12 | runtime | MIT | <https://github.com/tokio-rs/slab> |
| smallvec | 1.16.6 | runtime | MIT OR Apache-2.0 | <https://github.com/smallvec/smallvec> |
| stable_deref_trait | 1.2.1 | runtime | MIT OR Apache-2.0 | <https://github.com/storyyeller/stable_deref_trait> |
| syn | 3.0.10 | build | MIT OR Apache-2.0 | <https://github.com/dtolnay/syn> |
| target-lexicon | 0.13.6 | runtime | Apache-2.0 WITH LLVM-exception | <https://github.com/bytecodealliance/target-lexicon> |
| termcolor | 1.4.1 | runtime | Unlicense OR MIT | <https://github.com/BurntSushi/termcolor> |
| thiserror | 2.0.21 | runtime | MIT OR Apache-2.0 | <https://github.com/dtolnay/thiserror> |
| thiserror-impl | 2.0.21 | proc-macro | MIT OR Apache-2.0 | <https://github.com/dtolnay/thiserror> |
| typenum | 1.20.1 | runtime | MIT OR Apache-2.0 | <https://github.com/paholg/typenum> |
| unicode-ident | 1.0.27 | build | (MIT OR Apache-2.0) AND Unicode-3.0 | <https://github.com/dtolnay/unicode-ident> |
| unicode-width | 0.2.3 | runtime | MIT OR Apache-2.0 | <https://github.com/unicode-rs/unicode-width> |
| version_check | 0.9.5 | build | MIT OR Apache-2.0 | <https://github.com/SergioBenitez/version_check> |
| wasm-encoder | 0.263.0 | runtime | Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT | <https://github.com/bytecodealliance/wasm-tools/tree/main/crates/wasm-encoder> |
| wasmparser | 0.263.0 | runtime | Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT | <https://github.com/bytecodealliance/wasm-tools/tree/main/crates/wasmparser> |
| wasmprinter | 0.263.0 | runtime | Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT | <https://github.com/bytecodealliance/wasm-tools/tree/main/crates/wasmprinter> |
| wasmtime | 51.0.1 | runtime | Apache-2.0 WITH LLVM-exception | <https://github.com/bytecodealliance/wasmtime> |
| wasmtime-environ | 51.0.1 | runtime | Apache-2.0 WITH LLVM-exception | <https://github.com/bytecodealliance/wasmtime> |
| wasmtime-internal-component-util | 51.0.1 | runtime | Apache-2.0 WITH LLVM-exception | <https://github.com/bytecodealliance/wasmtime> |
| wasmtime-internal-core | 51.0.1 | runtime | Apache-2.0 WITH LLVM-exception |  |
| wasmtime-internal-cranelift | 51.0.1 | runtime | Apache-2.0 WITH LLVM-exception | <https://github.com/bytecodealliance/wasmtime> |
| wasmtime-internal-fiber | 51.0.1 | runtime | Apache-2.0 WITH LLVM-exception | <https://github.com/bytecodealliance/wasmtime> |
| wasmtime-internal-jit-debug | 51.0.1 | runtime | Apache-2.0 WITH LLVM-exception | <https://github.com/bytecodealliance/wasmtime> |
| wasmtime-internal-jit-icache-coherence | 51.0.1 | runtime | Apache-2.0 WITH LLVM-exception | <https://github.com/bytecodealliance/wasmtime> |
| wasmtime-internal-unwinder | 51.0.1 | runtime | Apache-2.0 WITH LLVM-exception | <https://github.com/bytecodealliance/wasmtime> |
| wasmtime-internal-versioned-export-macros | 51.0.1 | proc-macro | Apache-2.0 WITH LLVM-exception | <https://github.com/bytecodealliance/wasmtime> |
| wast | 263.0.0 | runtime | Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT | <https://github.com/bytecodealliance/wasm-tools/tree/main/crates/wast> |
| wat | 1.263.0 | runtime | Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT | <https://github.com/bytecodealliance/wasm-tools/tree/main/crates/wat> |
| winapi-util | 0.1.11 | runtime | Unlicense OR MIT | <https://github.com/BurntSushi/winapi-util> |
| windows-link | 0.2.1 | runtime | MIT OR Apache-2.0 | <https://github.com/microsoft/windows-rs> |
| windows-sys | 0.61.2 | runtime | MIT OR Apache-2.0 | <https://github.com/microsoft/windows-rs> |
| zmij | 1.0.23 | runtime | MIT | <https://github.com/dtolnay/zmij> |

## Runtime Attribution Summary

- **Apache-2.0 WITH LLVM-exception (21 `runtime`-scoped crates):** `cranelift-assembler-x64` 0.138.1, `cranelift-bforest` 0.138.1, `cranelift-bitset` 0.138.1, `cranelift-codegen` 0.138.1, `cranelift-codegen-shared` 0.138.1, `cranelift-control` 0.138.1, `cranelift-entity` 0.138.1, `cranelift-frontend` 0.138.1, `cranelift-native` 0.138.1, `pulley-interpreter` 51.0.1, `regalloc2` 0.15.4, `target-lexicon` 0.13.6, `wasmtime` 51.0.1, `wasmtime-environ` 51.0.1, `wasmtime-internal-component-util` 51.0.1, `wasmtime-internal-core` 51.0.1, `wasmtime-internal-cranelift` 51.0.1, `wasmtime-internal-fiber` 51.0.1, `wasmtime-internal-jit-debug` 51.0.1, `wasmtime-internal-jit-icache-coherence` 51.0.1, `wasmtime-internal-unwinder` 51.0.1 (Bytecode Alliance / Wasmtime contributors). Build-only (`cranelift-assembler-x64-meta`, `cranelift-codegen-meta`, `cranelift-isle`, `cranelift-srcgen`) and proc-macro (`pulley-macros`, `wasmtime-internal-versioned-export-macros`) rows are marked accordingly in the table above. Full license and LLVM Exception text are included verbatim below in accordance with Section 4(a) of the Apache License, Version 2.0.
- **Zlib (1 `runtime`-scoped crate):** `foldhash` 0.2.0 — Copyright (c) 2024 Orson Peters (Zlib License, included below).
- **MIT-only (4 `runtime`-scoped crates):** `generic-array` 0.14.7, `libm` 0.2.16, `slab` 0.4.12, `zmij` 1.0.23 (upstream copyright notices and full MIT License text included below).
- **Build / proc-macro only:** `unicode-ident` 1.0.27 (`(MIT OR Apache-2.0) AND Unicode-3.0`) is `build`-scoped (proc-macro helper only) and is not linked into release binaries.
## MIT License (Third-Party MIT Crates)

The following runtime-linked third-party crates are licensed exclusively under the MIT License:

- `generic-array` 0.14.7 — Copyright (c) 2015 Bartłomiej Kamiński
- `libm` 0.2.16 — `rust-lang/libm` contributors (`LICENSE.txt` upstream)
- `slab` 0.4.12 — Copyright (c) 2019 Carl Lerche
- `zmij` 1.0.23 — David Tolnay / `zmij` contributors (`LICENSE-MIT` upstream)

```text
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

## Zlib License (`foldhash` 0.2.0)

```text
Copyright (c) 2024 Orson Peters

This software is provided 'as-is', without any express or implied warranty. In
no event will the authors be held liable for any damages arising from the use of
this software.

Permission is granted to anyone to use this software for any purpose, including
commercial applications, and to alter it and redistribute it freely, subject to
the following restrictions:

1. The origin of this software must not be misrepresented; you must not claim
    that you wrote the original software. If you use this software in a product,
    an acknowledgment in the product documentation would be appreciated but is
    not required.

2. Altered source versions must be plainly marked as such, and must not be
    misrepresented as being the original software.

3. This notice may not be removed or altered from any source distribution.
```

## Apache License, Version 2.0 & LLVM Exception

```text
                                 Apache License
                           Version 2.0, January 2004
                        http://www.apache.org/licenses/

   TERMS AND CONDITIONS FOR USE, REPRODUCTION, AND DISTRIBUTION

   1. Definitions.

      "License" shall mean the terms and conditions for use, reproduction,
      and distribution as defined by Sections 1 through 9 of this document.

      "Licensor" shall mean the copyright owner or entity authorized by
      the copyright owner that is granting the License.

      "Legal Entity" shall mean the union of the acting entity and all
      other entities that control, are controlled by, or are under common
      control with that entity. For the purposes of this definition,
      "control" means (i) the power, direct or indirect, to cause the
      direction or management of such entity, whether by contract or
      otherwise, or (ii) ownership of fifty percent (50%) or more of the
      outstanding shares, or (iii) beneficial ownership of such entity.

      "You" (or "Your") shall mean an individual or Legal Entity
      exercising permissions granted by this License.

      "Source" form shall mean the preferred form for making modifications,
      including but not limited to software source code, documentation
      source, and configuration files.

      "Object" form shall mean any form resulting from mechanical
      transformation or translation of a Source form, including but
      not limited to compiled object code, generated documentation,
      and conversions to other media types.

      "Work" shall mean the work of authorship, whether in Source or
      Object form, made available under the License, as indicated by a
      copyright notice that is included in or attached to the work
      (an example is provided in the Appendix below).

      "Derivative Works" shall mean any work, whether in Source or Object
      form, that is based on (or derived from) the Work and for which the
      editorial revisions, annotations, elaborations, or other modifications
      represent, as a whole, an original work of authorship. For the purposes
      of this License, Derivative Works shall not include works that remain
      separable from, or merely link (or bind by name) to the interfaces of,
      the Work and Derivative Works thereof.

      "Contribution" shall mean any work of authorship, including
      the original version of the Work and any modifications or additions
      to that Work or Derivative Works thereof, that is intentionally
      submitted to Licensor for inclusion in the Work by the copyright owner
      or by an individual or Legal Entity authorized to submit on behalf of
      the copyright owner. For the purposes of this definition, "submitted"
      means any form of electronic, verbal, or written communication sent
      to the Licensor or its representatives, including but not limited to
      communication on electronic mailing lists, source code control systems,
      and issue tracking systems that are managed by, or on behalf of, the
      Licensor for the purpose of discussing and improving the Work, but
      excluding communication that is conspicuously marked or otherwise
      designated in writing by the copyright owner as "Not a Contribution."

      "Contributor" shall mean Licensor and any individual or Legal Entity
      on behalf of whom a Contribution has been received by Licensor and
      subsequently incorporated within the Work.

   2. Grant of Copyright License. Subject to the terms and conditions of
      this License, each Contributor hereby grants to You a perpetual,
      worldwide, non-exclusive, no-charge, royalty-free, irrevocable
      copyright license to reproduce, prepare Derivative Works of,
      publicly display, publicly perform, sublicense, and distribute the
      Work and such Derivative Works in Source or Object form.

   3. Grant of Patent License. Subject to the terms and conditions of
      this License, each Contributor hereby grants to You a perpetual,
      worldwide, non-exclusive, no-charge, royalty-free, irrevocable
      (except as stated in this section) patent license to make, have made,
      use, offer to sell, sell, import, and otherwise transfer the Work,
      where such license applies only to those patent claims licensable
      by such Contributor that are necessarily infringed by their
      Contribution(s) alone or by combination of their Contribution(s)
      with the Work to which such Contribution(s) was submitted. If You
      institute patent litigation against any entity (including a
      cross-claim or counterclaim in a lawsuit) alleging that the Work
      or a Contribution incorporated within the Work constitutes direct
      or contributory patent infringement, then any patent licenses
      granted to You under this License for that Work shall terminate
      as of the date such litigation is filed.

   4. Redistribution. You may reproduce and distribute copies of the
      Work or Derivative Works thereof in any medium, with or without
      modifications, and in Source or Object form, provided that You
      meet the following conditions:

      (a) You must give any other recipients of the Work or
          Derivative Works a copy of this License; and

      (b) You must cause any modified files to carry prominent notices
          stating that You changed the files; and

      (c) You must retain, in the Source form of any Derivative Works
          that You distribute, all copyright, patent, trademark, and
          attribution notices from the Source form of the Work,
          excluding those notices that do not pertain to any part of
          the Derivative Works; and

      (d) If the Work includes a "NOTICE" text file as part of its
          distribution, then any Derivative Works that You distribute must
          include a readable copy of the attribution notices contained
          within such NOTICE file, excluding those notices that do not
          pertain to any part of the Derivative Works, in at least one
          of the following places: within a NOTICE text file distributed
          as part of the Derivative Works; within the Source form or
          documentation, if provided along with the Derivative Works; or,
          within a display generated by the Derivative Works, if and
          wherever such third-party notices normally appear. The contents
          of the NOTICE file are for informational purposes only and
          do not modify the License. You may add Your own attribution
          notices within Derivative Works that You distribute, alongside
          or as an addendum to the NOTICE text from the Work, provided
          that such additional attribution notices cannot be construed
          as modifying the License.

      You may add Your own copyright statement to Your modifications and
      may provide additional or different license terms and conditions
      for use, reproduction, or distribution of Your modifications, or
      for any such Derivative Works as a whole, provided Your use,
      reproduction, and distribution of the Work otherwise complies with
      the conditions stated in this License.

   5. Submission of Contributions. Unless You explicitly state otherwise,
      any Contribution intentionally submitted for inclusion in the Work
      by You to the Licensor shall be under the terms and conditions of
      this License, without any additional terms or conditions.
      Notwithstanding the above, nothing herein shall supersede or modify
      the terms of any separate license agreement you may have executed
      with Licensor regarding such Contributions.

   6. Trademarks. This License does not grant permission to use the trade
      names, trademarks, service marks, or product names of the Licensor,
      except as required for reasonable and customary use in describing the
      origin of the Work and reproducing the content of the NOTICE file.

   7. Disclaimer of Warranty. Unless required by applicable law or
      agreed to in writing, Licensor provides the Work (and each
      Contributor provides its Contributions) on an "AS IS" BASIS,
      WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or
      implied, including, without limitation, any warranties or conditions
      of TITLE, NON-INFRINGEMENT, MERCHANTABILITY, or FITNESS FOR A
      PARTICULAR PURPOSE. You are solely responsible for determining the
      appropriateness of using or redistributing the Work and assume any
      risks associated with Your exercise of permissions under this License.

   8. Limitation of Liability. In no event and under no legal theory,
      whether in tort (including negligence), contract, or otherwise,
      unless required by applicable law (such as deliberate and grossly
      negligent acts) or agreed to in writing, shall any Contributor be
      liable to You for damages, including any direct, indirect, special,
      incidental, or consequential damages of any character arising as a
      result of this License or out of the use or inability to use the
      Work (including but not limited to damages for loss of goodwill,
      work stoppage, computer failure or malfunction, or any and all
      other commercial damages or losses), even if such Contributor
      has been advised of the possibility of such damages.

   9. Accepting Warranty or Additional Liability. While redistributing
      the Work or Derivative Works thereof, You may choose to offer,
      and charge a fee for, acceptance of support, warranty, indemnity,
      or other liability obligations and/or rights consistent with this
      License. However, in accepting such obligations, You may act only
      on Your own behalf and on Your sole responsibility, not on behalf
      of any other Contributor, and only if You agree to indemnify,
      defend, and hold each Contributor harmless for any liability
      incurred by, or claims asserted against, such Contributor by reason
      of your accepting any such warranty or additional liability.

   END OF TERMS AND CONDITIONS

   APPENDIX: How to apply the Apache License to your work.

      To apply the Apache License to your work, attach the following
      boilerplate notice, with the fields enclosed by brackets "[]"
      replaced with your own identifying information. (Don't include
      the brackets!)  The text should be enclosed in the appropriate
      comment syntax for the file format. We also recommend that a
      file or class name and description of purpose be included on the
      same "printed page" as the copyright notice for easier
      identification within third-party archives.

   Copyright [yyyy] [name of copyright owner]

   Licensed under the Apache License, Version 2.0 (the "License");
   you may not use this file except in compliance with the License.
   You may obtain a copy of the License at

       http://www.apache.org/licenses/LICENSE-2.0

   Unless required by applicable law or agreed to in writing, software
   distributed under the License is distributed on an "AS IS" BASIS,
   WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
   See the License for the specific language governing permissions and
   limitations under the License.


--- LLVM Exceptions to the Apache 2.0 License ----

As an exception, if, as a result of your compiling your source code, portions
of this Software are embedded into an Object form of such source code, you
may redistribute such embedded portions in such Object form without complying
with the conditions of Sections 4(a), 4(b) and 4(d) of the License.

In addition, if you combine or link compiled forms of this Software with
software that is licensed under the GPLv2 ("Combined Software") and if a
court of competent jurisdiction determines that the patent provision (Section
3), the indemnity provision (Section 9) or other Section of the License
conflicts with the conditions of the GPLv2, you may retroactively and
prospectively choose to deem waived or otherwise exclude such Section(s) of
the License, but only in their entirety and only with respect to the Combined
Software.
```
