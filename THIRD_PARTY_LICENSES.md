# Third-party licenses

GreenGateway is licensed under [Apache-2.0](LICENSE). It is built from the open source packages below, each under its own license.

- **What is listed:** every package the released programs are compiled or bundled from, on any platform. Some are used only on platforms other than yours. Tools used only for development and tests are left out.
- **Where a license comes from:** it is what the package declares, as an [SPDX expression](https://spdx.org/licenses/). With `OR`, you may choose. With `AND`, all of them apply.
- **What is not listed:** the versions, which are in [`Cargo.lock`](Cargo.lock) and the `package-lock.json` files, and the Debian packages in the container image's base.
- **Where the license texts are:** in [`THIRD_PARTY_NOTICES.txt`](THIRD_PARTY_NOTICES.txt). The container image has it in `/usr/share/doc/greengateway`, and each `ggctl` archive has it beside the program. Both also carry the notices of the Rust standard library.
- **Which licenses are allowed:** the [dependency policy](docs/deployment/cargo-dependency-policy.md) checks every Rust package.

Both files are generated, and CI fails when one is out of date. Do not edit them. Run `python scripts/third_party_licenses.py write`.

## Rust packages

`libsqlite3-sys` includes the SQLite source, which is in the [public domain](https://www.sqlite.org/copyright.html).

| Package | License | Used in |
| --- | --- | --- |
| [aead](https://crates.io/crates/aead) | MIT OR Apache-2.0 | `gateway` |
| [ahash](https://crates.io/crates/ahash) | MIT OR Apache-2.0 | `gateway`, `ggctl` |
| [aho-corasick](https://crates.io/crates/aho-corasick) | Unlicense OR MIT | `gateway`, `ggctl` |
| [allocator-api2](https://crates.io/crates/allocator-api2) | MIT OR Apache-2.0 | `gateway`, `ggctl` |
| [ambient-authority](https://crates.io/crates/ambient-authority) | Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT | `gateway`, `ggctl` |
| [arc-swap](https://crates.io/crates/arc-swap) | MIT OR Apache-2.0 | `gateway` |
| [async-trait](https://crates.io/crates/async-trait) | MIT OR Apache-2.0 | `gateway` |
| [atomic-waker](https://crates.io/crates/atomic-waker) | Apache-2.0 OR MIT | `gateway`, `ggctl` |
| [autocfg](https://crates.io/crates/autocfg) | Apache-2.0 OR MIT | `gateway`, `ggctl` |
| [aws-lc-rs](https://crates.io/crates/aws-lc-rs) | ISC AND (Apache-2.0 OR ISC) | `gateway`, `ggctl` |
| [aws-lc-sys](https://crates.io/crates/aws-lc-sys) | ISC AND (Apache-2.0 OR ISC) AND Apache-2.0 AND MIT AND BSD-3-Clause AND (Apache-2.0 OR ISC OR MIT) AND (Apache-2.0 OR ISC OR MIT-0) | `gateway`, `ggctl` |
| [axum](https://crates.io/crates/axum) | MIT | `gateway` |
| [axum-core](https://crates.io/crates/axum-core) | MIT | `gateway` |
| [base64](https://crates.io/crates/base64) | MIT OR Apache-2.0 | `gateway`, `ggctl` |
| [base64ct](https://crates.io/crates/base64ct) | Apache-2.0 OR MIT | `gateway` |
| [bit-set](https://crates.io/crates/bit-set) | Apache-2.0 OR MIT | `gateway`, `ggctl` |
| [bit-vec](https://crates.io/crates/bit-vec) | Apache-2.0 OR MIT | `gateway`, `ggctl` |
| [bitflags](https://crates.io/crates/bitflags) | MIT OR Apache-2.0 | `gateway`, `ggctl` |
| [block-buffer](https://crates.io/crates/block-buffer) | MIT OR Apache-2.0 | `gateway`, `ggctl` |
| [borrow-or-share](https://crates.io/crates/borrow-or-share) | MIT-0 | `gateway`, `ggctl` |
| [bumpalo](https://crates.io/crates/bumpalo) | MIT OR Apache-2.0 | `gateway`, `ggctl` |
| [bytecount](https://crates.io/crates/bytecount) | Apache-2.0 OR MIT | `gateway`, `ggctl` |
| [byteorder](https://crates.io/crates/byteorder) | Unlicense OR MIT | `gateway` |
| [bytes](https://crates.io/crates/bytes) | MIT | `gateway`, `ggctl` |
| [cap-fs-ext](https://crates.io/crates/cap-fs-ext) | Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT | `gateway`, `ggctl` |
| [cap-primitives](https://crates.io/crates/cap-primitives) | Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT | `gateway`, `ggctl` |
| [cap-std](https://crates.io/crates/cap-std) | Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT | `gateway`, `ggctl` |
| [cc](https://crates.io/crates/cc) | MIT OR Apache-2.0 | `gateway`, `ggctl` |
| [cfg-if](https://crates.io/crates/cfg-if) | MIT OR Apache-2.0 | `gateway`, `ggctl` |
| [cfg_aliases](https://crates.io/crates/cfg_aliases) | MIT | `gateway`, `ggctl` |
| [chacha20](https://crates.io/crates/chacha20) | MIT OR Apache-2.0 | `gateway`, `ggctl` |
| [chacha20poly1305](https://crates.io/crates/chacha20poly1305) | Apache-2.0 OR MIT | `gateway` |
| [cipher](https://crates.io/crates/cipher) | MIT OR Apache-2.0 | `gateway`, `ggctl` |
| [cmake](https://crates.io/crates/cmake) | MIT OR Apache-2.0 | `gateway`, `ggctl` |
| [cmov](https://crates.io/crates/cmov) | Apache-2.0 OR MIT | `gateway`, `ggctl` |
| [combine](https://crates.io/crates/combine) | MIT | `gateway`, `ggctl` |
| [const-oid](https://crates.io/crates/const-oid) | Apache-2.0 OR MIT | `gateway`, `ggctl` |
| [core-foundation](https://crates.io/crates/core-foundation) | MIT OR Apache-2.0 | `gateway`, `ggctl` |
| [core-foundation-sys](https://crates.io/crates/core-foundation-sys) | MIT OR Apache-2.0 | `gateway`, `ggctl` |
| [cpufeatures](https://crates.io/crates/cpufeatures) | MIT OR Apache-2.0 | `gateway`, `ggctl` |
| [crossbeam-utils](https://crates.io/crates/crossbeam-utils) | MIT OR Apache-2.0 | `gateway` |
| [crypto-common](https://crates.io/crates/crypto-common) | MIT OR Apache-2.0 | `gateway`, `ggctl` |
| [ctutils](https://crates.io/crates/ctutils) | Apache-2.0 OR MIT | `gateway`, `ggctl` |
| [data-encoding](https://crates.io/crates/data-encoding) | MIT | `gateway`, `ggctl` |
| [deadpool](https://crates.io/crates/deadpool) | MIT OR Apache-2.0 | `gateway` |
| [deadpool-postgres](https://crates.io/crates/deadpool-postgres) | MIT OR Apache-2.0 | `gateway` |
| [deadpool-runtime](https://crates.io/crates/deadpool-runtime) | MIT OR Apache-2.0 | `gateway` |
| [der](https://crates.io/crates/der) | Apache-2.0 OR MIT | `gateway` |
| [der_derive](https://crates.io/crates/der_derive) | Apache-2.0 OR MIT | `gateway` |
| [deranged](https://crates.io/crates/deranged) | MIT OR Apache-2.0 | `gateway`, `ggctl` |
| [digest](https://crates.io/crates/digest) | MIT OR Apache-2.0 | `gateway`, `ggctl` |
| [displaydoc](https://crates.io/crates/displaydoc) | MIT OR Apache-2.0 | `gateway`, `ggctl` |
| [dunce](https://crates.io/crates/dunce) | CC0-1.0 OR MIT-0 OR Apache-2.0 | `gateway`, `ggctl` |
| [dyn-clone](https://crates.io/crates/dyn-clone) | MIT OR Apache-2.0 | `gateway` |
| [email_address](https://crates.io/crates/email_address) | MIT | `gateway`, `ggctl` |
| [equivalent](https://crates.io/crates/equivalent) | Apache-2.0 OR MIT | `gateway`, `ggctl` |
| [errno](https://crates.io/crates/errno) | MIT OR Apache-2.0 | `gateway`, `ggctl` |
| [evmap](https://crates.io/crates/evmap) | MIT OR Apache-2.0 | `gateway` |
| [fallible-iterator](https://crates.io/crates/fallible-iterator) | MIT OR Apache-2.0 | `gateway`, `ggctl` |
| [fallible-streaming-iterator](https://crates.io/crates/fallible-streaming-iterator) | MIT OR Apache-2.0 | `gateway`, `ggctl` |
| [fancy-regex](https://crates.io/crates/fancy-regex) | MIT | `gateway`, `ggctl` |
| [find-msvc-tools](https://crates.io/crates/find-msvc-tools) | MIT OR Apache-2.0 | `gateway`, `ggctl` |
| [flagset](https://crates.io/crates/flagset) | Apache-2.0 | `gateway` |
| [fluent-uri](https://crates.io/crates/fluent-uri) | MIT | `gateway`, `ggctl` |
| [fnv](https://crates.io/crates/fnv) | Apache-2.0 OR MIT | `gateway`, `ggctl` |
| [foldhash](https://crates.io/crates/foldhash) | Zlib | `gateway`, `ggctl` |
| [form_urlencoded](https://crates.io/crates/form_urlencoded) | MIT OR Apache-2.0 | `gateway`, `ggctl` |
| [fraction](https://crates.io/crates/fraction) | MIT OR Apache-2.0 | `gateway`, `ggctl` |
| [fs-set-times](https://crates.io/crates/fs-set-times) | Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT | `gateway`, `ggctl` |
| [fs_extra](https://crates.io/crates/fs_extra) | MIT | `gateway`, `ggctl` |
| [futures](https://crates.io/crates/futures) | MIT OR Apache-2.0 | `gateway` |
| [futures-channel](https://crates.io/crates/futures-channel) | MIT OR Apache-2.0 | `gateway`, `ggctl` |
| [futures-core](https://crates.io/crates/futures-core) | MIT OR Apache-2.0 | `gateway`, `ggctl` |
| [futures-executor](https://crates.io/crates/futures-executor) | MIT OR Apache-2.0 | `gateway` |
| [futures-io](https://crates.io/crates/futures-io) | MIT OR Apache-2.0 | `gateway`, `ggctl` |
| [futures-macro](https://crates.io/crates/futures-macro) | MIT OR Apache-2.0 | `gateway`, `ggctl` |
| [futures-sink](https://crates.io/crates/futures-sink) | MIT OR Apache-2.0 | `gateway`, `ggctl` |
| [futures-task](https://crates.io/crates/futures-task) | MIT OR Apache-2.0 | `gateway`, `ggctl` |
| [futures-util](https://crates.io/crates/futures-util) | MIT OR Apache-2.0 | `gateway`, `ggctl` |
| [generator](https://crates.io/crates/generator) | MIT OR Apache-2.0 | `gateway` |
| [generic-array](https://crates.io/crates/generic-array) | MIT | `gateway` |
| [getrandom](https://crates.io/crates/getrandom) | MIT OR Apache-2.0 | `gateway`, `ggctl` |
| [h2](https://crates.io/crates/h2) | MIT | `gateway`, `ggctl` |
| [hashbag](https://crates.io/crates/hashbag) | MIT OR Apache-2.0 | `gateway` |
| [hashbrown](https://crates.io/crates/hashbrown) | MIT OR Apache-2.0 | `gateway`, `ggctl` |
| [hashlink](https://crates.io/crates/hashlink) | MIT OR Apache-2.0 | `gateway`, `ggctl` |
| [heck](https://crates.io/crates/heck) | MIT OR Apache-2.0 | `gateway`, `ggctl` |
| [hex](https://crates.io/crates/hex) | MIT OR Apache-2.0 | `gateway`, `ggctl` |
| [hmac](https://crates.io/crates/hmac) | MIT OR Apache-2.0 | `gateway` |
| [http](https://crates.io/crates/http) | MIT OR Apache-2.0 | `gateway`, `ggctl` |
| [http-body](https://crates.io/crates/http-body) | MIT | `gateway`, `ggctl` |
| [http-body-util](https://crates.io/crates/http-body-util) | MIT | `gateway`, `ggctl` |
| [httparse](https://crates.io/crates/httparse) | MIT OR Apache-2.0 | `gateway`, `ggctl` |
| [httpdate](https://crates.io/crates/httpdate) | MIT OR Apache-2.0 | `gateway`, `ggctl` |
| [hybrid-array](https://crates.io/crates/hybrid-array) | MIT OR Apache-2.0 | `gateway`, `ggctl` |
| [hyper](https://crates.io/crates/hyper) | MIT | `gateway`, `ggctl` |
| [hyper-rustls](https://crates.io/crates/hyper-rustls) | Apache-2.0 OR ISC OR MIT | `gateway`, `ggctl` |
| [hyper-util](https://crates.io/crates/hyper-util) | MIT | `gateway`, `ggctl` |
| [icu_collections](https://crates.io/crates/icu_collections) | Unicode-3.0 | `gateway`, `ggctl` |
| [icu_locale_core](https://crates.io/crates/icu_locale_core) | Unicode-3.0 | `gateway`, `ggctl` |
| [icu_normalizer](https://crates.io/crates/icu_normalizer) | Unicode-3.0 | `gateway`, `ggctl` |
| [icu_normalizer_data](https://crates.io/crates/icu_normalizer_data) | Unicode-3.0 | `gateway`, `ggctl` |
| [icu_properties](https://crates.io/crates/icu_properties) | Unicode-3.0 | `gateway`, `ggctl` |
| [icu_properties_data](https://crates.io/crates/icu_properties_data) | Unicode-3.0 | `gateway`, `ggctl` |
| [icu_provider](https://crates.io/crates/icu_provider) | Unicode-3.0 | `gateway`, `ggctl` |
| [idna](https://crates.io/crates/idna) | MIT OR Apache-2.0 | `gateway`, `ggctl` |
| [idna_adapter](https://crates.io/crates/idna_adapter) | Apache-2.0 OR MIT | `gateway`, `ggctl` |
| [indexmap](https://crates.io/crates/indexmap) | Apache-2.0 OR MIT | `gateway`, `ggctl` |
| [inotify](https://crates.io/crates/inotify) | ISC | `gateway` |
| [inotify-sys](https://crates.io/crates/inotify-sys) | ISC | `gateway` |
| [inout](https://crates.io/crates/inout) | MIT OR Apache-2.0 | `gateway`, `ggctl` |
| [io-extras](https://crates.io/crates/io-extras) | Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT | `gateway`, `ggctl` |
| [io-lifetimes](https://crates.io/crates/io-lifetimes) | Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT | `gateway`, `ggctl` |
| [ipnet](https://crates.io/crates/ipnet) | MIT OR Apache-2.0 | `gateway`, `ggctl` |
| [itoa](https://crates.io/crates/itoa) | MIT OR Apache-2.0 | `gateway`, `ggctl` |
| [jiff](https://crates.io/crates/jiff) | Unlicense OR MIT | `gateway` |
| [jiff-core](https://crates.io/crates/jiff-core) | Unlicense OR MIT | `gateway` |
| [jiff-static](https://crates.io/crates/jiff-static) | Unlicense OR MIT | `gateway` |
| [jni](https://crates.io/crates/jni) | MIT OR Apache-2.0 | `gateway`, `ggctl` |
| [jni-macros](https://crates.io/crates/jni-macros) | MIT OR Apache-2.0 | `gateway`, `ggctl` |
| [jni-sys](https://crates.io/crates/jni-sys) | MIT OR Apache-2.0 | `gateway`, `ggctl` |
| [jni-sys-macros](https://crates.io/crates/jni-sys-macros) | MIT OR Apache-2.0 | `gateway`, `ggctl` |
| [jobserver](https://crates.io/crates/jobserver) | MIT OR Apache-2.0 | `gateway`, `ggctl` |
| [js-sys](https://crates.io/crates/js-sys) | MIT OR Apache-2.0 | `gateway`, `ggctl` |
| [jsonschema](https://crates.io/crates/jsonschema) | MIT | `gateway`, `ggctl` |
| [jsonschema-graph](https://crates.io/crates/jsonschema-graph) | MIT | `gateway`, `ggctl` |
| [jsonschema-macros](https://crates.io/crates/jsonschema-macros) | MIT | `gateway`, `ggctl` |
| [jsonschema-macros-core](https://crates.io/crates/jsonschema-macros-core) | MIT | `gateway`, `ggctl` |
| [jsonschema-regex](https://crates.io/crates/jsonschema-regex) | MIT | `gateway`, `ggctl` |
| [jsonschema-value](https://crates.io/crates/jsonschema-value) | MIT | `gateway`, `ggctl` |
| [jsonwebtoken](https://crates.io/crates/jsonwebtoken) | MIT | `gateway` |
| [kqueue](https://crates.io/crates/kqueue) | MIT | `gateway` |
| [kqueue-sys](https://crates.io/crates/kqueue-sys) | MIT | `gateway` |
| [lazy_static](https://crates.io/crates/lazy_static) | MIT OR Apache-2.0 | `gateway` |
| [left-right](https://crates.io/crates/left-right) | MIT OR Apache-2.0 | `gateway` |
| [libc](https://crates.io/crates/libc) | MIT OR Apache-2.0 | `gateway`, `ggctl` |
| [libmimalloc-sys](https://crates.io/crates/libmimalloc-sys) | MIT | `gateway` |
| [libredox](https://crates.io/crates/libredox) | MIT | `gateway` |
| [libsqlite3-sys](https://crates.io/crates/libsqlite3-sys) | MIT | `gateway`, `ggctl` |
| [libyaml-rs](https://crates.io/crates/libyaml-rs) | MIT | `gateway` |
| [linux-raw-sys](https://crates.io/crates/linux-raw-sys) | Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT | `gateway`, `ggctl` |
| [litemap](https://crates.io/crates/litemap) | Unicode-3.0 | `gateway`, `ggctl` |
| [lock_api](https://crates.io/crates/lock_api) | MIT OR Apache-2.0 | `gateway`, `ggctl` |
| [log](https://crates.io/crates/log) | MIT OR Apache-2.0 | `gateway`, `ggctl` |
| [loom](https://crates.io/crates/loom) | MIT | `gateway` |
| [lru-slab](https://crates.io/crates/lru-slab) | MIT OR Apache-2.0 OR Zlib | `gateway`, `ggctl` |
| [matchers](https://crates.io/crates/matchers) | MIT | `gateway` |
| [matchit](https://crates.io/crates/matchit) | MIT AND BSD-3-Clause | `gateway` |
| [maybe-owned](https://crates.io/crates/maybe-owned) | MIT OR Apache-2.0 | `gateway`, `ggctl` |
| [md-5](https://crates.io/crates/md-5) | MIT OR Apache-2.0 | `gateway` |
| [memchr](https://crates.io/crates/memchr) | Unlicense OR MIT | `gateway`, `ggctl` |
| [metrics](https://crates.io/crates/metrics) | MIT | `gateway` |
| [metrics-exporter-prometheus](https://crates.io/crates/metrics-exporter-prometheus) | MIT AND Apache-2.0 | `gateway` |
| [metrics-util](https://crates.io/crates/metrics-util) | MIT | `gateway` |
| [micromap](https://crates.io/crates/micromap) | MIT | `gateway`, `ggctl` |
| [mimalloc](https://crates.io/crates/mimalloc) | MIT | `gateway` |
| [mime](https://crates.io/crates/mime) | MIT OR Apache-2.0 | `gateway` |
| [mime_guess](https://crates.io/crates/mime_guess) | MIT | `gateway` |
| [mio](https://crates.io/crates/mio) | MIT | `gateway`, `ggctl` |
| [notify](https://crates.io/crates/notify) | CC0-1.0 | `gateway` |
| [notify-types](https://crates.io/crates/notify-types) | MIT OR Apache-2.0 | `gateway` |
| [nu-ansi-term](https://crates.io/crates/nu-ansi-term) | MIT | `gateway` |
| [num](https://crates.io/crates/num) | MIT OR Apache-2.0 | `gateway`, `ggctl` |
| [num-bigint](https://crates.io/crates/num-bigint) | MIT OR Apache-2.0 | `gateway`, `ggctl` |
| [num-complex](https://crates.io/crates/num-complex) | MIT OR Apache-2.0 | `gateway`, `ggctl` |
| [num-conv](https://crates.io/crates/num-conv) | MIT OR Apache-2.0 | `gateway`, `ggctl` |
| [num-integer](https://crates.io/crates/num-integer) | MIT OR Apache-2.0 | `gateway`, `ggctl` |
| [num-iter](https://crates.io/crates/num-iter) | MIT OR Apache-2.0 | `gateway`, `ggctl` |
| [num-rational](https://crates.io/crates/num-rational) | MIT OR Apache-2.0 | `gateway`, `ggctl` |
| [num-traits](https://crates.io/crates/num-traits) | MIT OR Apache-2.0 | `gateway`, `ggctl` |
| [objc2-core-foundation](https://crates.io/crates/objc2-core-foundation) | Zlib OR Apache-2.0 OR MIT | `gateway` |
| [objc2-core-services](https://crates.io/crates/objc2-core-services) | Zlib OR Apache-2.0 OR MIT | `gateway` |
| [objc2-system-configuration](https://crates.io/crates/objc2-system-configuration) | Zlib OR Apache-2.0 OR MIT | `gateway` |
| [once_cell](https://crates.io/crates/once_cell) | MIT OR Apache-2.0 | `gateway`, `ggctl` |
| [openssl-probe](https://crates.io/crates/openssl-probe) | MIT OR Apache-2.0 | `gateway`, `ggctl` |
| [outref](https://crates.io/crates/outref) | MIT | `gateway`, `ggctl` |
| [parking_lot](https://crates.io/crates/parking_lot) | MIT OR Apache-2.0 | `gateway`, `ggctl` |
| [parking_lot_core](https://crates.io/crates/parking_lot_core) | MIT OR Apache-2.0 | `gateway`, `ggctl` |
| [pastey](https://crates.io/crates/pastey) | MIT OR Apache-2.0 | `gateway` |
| [pem](https://crates.io/crates/pem) | MIT | `gateway` |
| [percent-encoding](https://crates.io/crates/percent-encoding) | MIT OR Apache-2.0 | `gateway`, `ggctl` |
| [phf](https://crates.io/crates/phf) | MIT | `gateway` |
| [phf_shared](https://crates.io/crates/phf_shared) | MIT | `gateway` |
| [pin-project-lite](https://crates.io/crates/pin-project-lite) | Apache-2.0 OR MIT | `gateway`, `ggctl` |
| [pkg-config](https://crates.io/crates/pkg-config) | MIT OR Apache-2.0 | `gateway`, `ggctl` |
| [poly1305](https://crates.io/crates/poly1305) | Apache-2.0 OR MIT | `gateway` |
| [portable-atomic](https://crates.io/crates/portable-atomic) | Apache-2.0 OR MIT | `gateway` |
| [portable-atomic-util](https://crates.io/crates/portable-atomic-util) | Apache-2.0 OR MIT | `gateway` |
| [postgres-protocol](https://crates.io/crates/postgres-protocol) | MIT OR Apache-2.0 | `gateway` |
| [postgres-types](https://crates.io/crates/postgres-types) | MIT OR Apache-2.0 | `gateway` |
| [potential_utf](https://crates.io/crates/potential_utf) | Unicode-3.0 | `gateway`, `ggctl` |
| [powerfmt](https://crates.io/crates/powerfmt) | MIT OR Apache-2.0 | `gateway`, `ggctl` |
| [ppv-lite86](https://crates.io/crates/ppv-lite86) | MIT OR Apache-2.0 | `gateway` |
| [proc-macro-crate](https://crates.io/crates/proc-macro-crate) | MIT OR Apache-2.0 | `gateway`, `ggctl` |
| [proc-macro2](https://crates.io/crates/proc-macro2) | MIT OR Apache-2.0 | `gateway`, `ggctl` |
| [pulldown-cmark](https://crates.io/crates/pulldown-cmark) | MIT | `gateway` |
| [quanta](https://crates.io/crates/quanta) | MIT | `gateway` |
| [quinn](https://crates.io/crates/quinn) | MIT OR Apache-2.0 | `gateway`, `ggctl` |
| [quinn-proto](https://crates.io/crates/quinn-proto) | MIT OR Apache-2.0 | `gateway`, `ggctl` |
| [quinn-udp](https://crates.io/crates/quinn-udp) | MIT OR Apache-2.0 | `gateway`, `ggctl` |
| [quote](https://crates.io/crates/quote) | MIT OR Apache-2.0 | `gateway`, `ggctl` |
| [r-efi](https://crates.io/crates/r-efi) | MIT OR Apache-2.0 OR LGPL-2.1-or-later | `gateway`, `ggctl` |
| [rand](https://crates.io/crates/rand) | MIT OR Apache-2.0 | `gateway`, `ggctl` |
| [rand_chacha](https://crates.io/crates/rand_chacha) | MIT OR Apache-2.0 | `gateway` |
| [rand_core](https://crates.io/crates/rand_core) | MIT OR Apache-2.0 | `gateway`, `ggctl` |
| [rand_pcg](https://crates.io/crates/rand_pcg) | MIT OR Apache-2.0 | `gateway`, `ggctl` |
| [rand_xoshiro](https://crates.io/crates/rand_xoshiro) | MIT OR Apache-2.0 | `gateway` |
| [rapidhash](https://crates.io/crates/rapidhash) | MIT OR Apache-2.0 | `gateway` |
| [raw-cpuid](https://crates.io/crates/raw-cpuid) | MIT | `gateway` |
| [redox_syscall](https://crates.io/crates/redox_syscall) | MIT | `gateway`, `ggctl` |
| [ref-cast](https://crates.io/crates/ref-cast) | MIT OR Apache-2.0 | `gateway`, `ggctl` |
| [ref-cast-impl](https://crates.io/crates/ref-cast-impl) | MIT OR Apache-2.0 | `gateway`, `ggctl` |
| [referencing](https://crates.io/crates/referencing) | MIT | `gateway`, `ggctl` |
| [regex](https://crates.io/crates/regex) | MIT OR Apache-2.0 | `gateway`, `ggctl` |
| [regex-automata](https://crates.io/crates/regex-automata) | MIT OR Apache-2.0 | `gateway`, `ggctl` |
| [regex-syntax](https://crates.io/crates/regex-syntax) | MIT OR Apache-2.0 | `gateway`, `ggctl` |
| [reqwest](https://crates.io/crates/reqwest) | MIT OR Apache-2.0 | `gateway`, `ggctl` |
| [ring](https://crates.io/crates/ring) | Apache-2.0 AND ISC | `gateway`, `ggctl` |
| [rmcp](https://crates.io/crates/rmcp) | Apache-2.0 | `gateway` |
| [rsqlite-vfs](https://crates.io/crates/rsqlite-vfs) | MIT | `gateway`, `ggctl` |
| [rusqlite](https://crates.io/crates/rusqlite) | MIT | `gateway`, `ggctl` |
| [rust-embed](https://crates.io/crates/rust-embed) | MIT | `gateway` |
| [rust-embed-impl](https://crates.io/crates/rust-embed-impl) | MIT | `gateway` |
| [rust-embed-utils](https://crates.io/crates/rust-embed-utils) | MIT | `gateway` |
| [rustc-hash](https://crates.io/crates/rustc-hash) | Apache-2.0 OR MIT | `gateway`, `ggctl` |
| [rustc_version](https://crates.io/crates/rustc_version) | MIT OR Apache-2.0 | `gateway`, `ggctl` |
| [rustix](https://crates.io/crates/rustix) | Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT | `gateway`, `ggctl` |
| [rustix-linux-procfs](https://crates.io/crates/rustix-linux-procfs) | Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT | `gateway`, `ggctl` |
| [rustls](https://crates.io/crates/rustls) | Apache-2.0 OR ISC OR MIT | `gateway`, `ggctl` |
| [rustls-native-certs](https://crates.io/crates/rustls-native-certs) | Apache-2.0 OR ISC OR MIT | `gateway`, `ggctl` |
| [rustls-pki-types](https://crates.io/crates/rustls-pki-types) | MIT OR Apache-2.0 | `gateway`, `ggctl` |
| [rustls-platform-verifier](https://crates.io/crates/rustls-platform-verifier) | MIT OR Apache-2.0 | `gateway`, `ggctl` |
| [rustls-platform-verifier-android](https://crates.io/crates/rustls-platform-verifier-android) | MIT OR Apache-2.0 | `gateway`, `ggctl` |
| [rustls-webpki](https://crates.io/crates/rustls-webpki) | ISC | `gateway`, `ggctl` |
| [rustversion](https://crates.io/crates/rustversion) | MIT OR Apache-2.0 | `gateway`, `ggctl` |
| [ryu](https://crates.io/crates/ryu) | Apache-2.0 OR BSL-1.0 | `gateway` |
| [same-file](https://crates.io/crates/same-file) | Unlicense OR MIT | `gateway`, `ggctl` |
| [schannel](https://crates.io/crates/schannel) | MIT | `gateway`, `ggctl` |
| [schemars](https://crates.io/crates/schemars) | MIT | `gateway` |
| [schemars_derive](https://crates.io/crates/schemars_derive) | MIT | `gateway` |
| [scoped-tls](https://crates.io/crates/scoped-tls) | MIT OR Apache-2.0 | `gateway` |
| [scopeguard](https://crates.io/crates/scopeguard) | MIT OR Apache-2.0 | `gateway`, `ggctl` |
| [security-framework](https://crates.io/crates/security-framework) | MIT OR Apache-2.0 | `gateway`, `ggctl` |
| [security-framework-sys](https://crates.io/crates/security-framework-sys) | MIT OR Apache-2.0 | `gateway`, `ggctl` |
| [semver](https://crates.io/crates/semver) | MIT OR Apache-2.0 | `gateway`, `ggctl` |
| [serde](https://crates.io/crates/serde) | MIT OR Apache-2.0 | `gateway`, `ggctl` |
| [serde_core](https://crates.io/crates/serde_core) | MIT OR Apache-2.0 | `gateway`, `ggctl` |
| [serde_derive](https://crates.io/crates/serde_derive) | MIT OR Apache-2.0 | `gateway`, `ggctl` |
| [serde_derive_internals](https://crates.io/crates/serde_derive_internals) | MIT OR Apache-2.0 | `gateway` |
| [serde_json](https://crates.io/crates/serde_json) | MIT OR Apache-2.0 | `gateway`, `ggctl` |
| [serde_path_to_error](https://crates.io/crates/serde_path_to_error) | MIT OR Apache-2.0 | `gateway` |
| [serde_urlencoded](https://crates.io/crates/serde_urlencoded) | MIT OR Apache-2.0 | `gateway` |
| [sha1](https://crates.io/crates/sha1) | MIT OR Apache-2.0 | `gateway` |
| [sha2](https://crates.io/crates/sha2) | MIT OR Apache-2.0 | `gateway`, `ggctl` |
| [sharded-slab](https://crates.io/crates/sharded-slab) | MIT | `gateway` |
| [shlex](https://crates.io/crates/shlex) | MIT OR Apache-2.0 | `gateway`, `ggctl` |
| [signal-hook-registry](https://crates.io/crates/signal-hook-registry) | MIT OR Apache-2.0 | `gateway`, `ggctl` |
| [signature](https://crates.io/crates/signature) | Apache-2.0 OR MIT | `gateway` |
| [simd_cesu8](https://crates.io/crates/simd_cesu8) | Apache-2.0 OR MIT | `gateway`, `ggctl` |
| [simdutf8](https://crates.io/crates/simdutf8) | MIT OR Apache-2.0 | `gateway`, `ggctl` |
| [simple_asn1](https://crates.io/crates/simple_asn1) | ISC | `gateway` |
| [siphasher](https://crates.io/crates/siphasher) | MIT OR Apache-2.0 | `gateway` |
| [sketches-ddsketch](https://crates.io/crates/sketches-ddsketch) | Apache-2.0 | `gateway` |
| [slab](https://crates.io/crates/slab) | MIT | `gateway`, `ggctl` |
| [smallvec](https://crates.io/crates/smallvec) | MIT OR Apache-2.0 | `gateway`, `ggctl` |
| [socket2](https://crates.io/crates/socket2) | MIT OR Apache-2.0 | `gateway`, `ggctl` |
| [spki](https://crates.io/crates/spki) | Apache-2.0 OR MIT | `gateway` |
| [sqlite-wasm-rs](https://crates.io/crates/sqlite-wasm-rs) | MIT | `gateway`, `ggctl` |
| [sse-stream](https://crates.io/crates/sse-stream) | MIT OR Apache-2.0 | `gateway` |
| [stable_deref_trait](https://crates.io/crates/stable_deref_trait) | MIT OR Apache-2.0 | `gateway`, `ggctl` |
| [stringprep](https://crates.io/crates/stringprep) | MIT OR Apache-2.0 | `gateway` |
| [strum](https://crates.io/crates/strum) | MIT | `gateway`, `ggctl` |
| [strum_macros](https://crates.io/crates/strum_macros) | MIT | `gateway`, `ggctl` |
| [subtle](https://crates.io/crates/subtle) | BSD-3-Clause | `gateway`, `ggctl` |
| [syn](https://crates.io/crates/syn) | MIT OR Apache-2.0 | `gateway`, `ggctl` |
| [sync_wrapper](https://crates.io/crates/sync_wrapper) | Apache-2.0 | `gateway`, `ggctl` |
| [synstructure](https://crates.io/crates/synstructure) | MIT | `gateway`, `ggctl` |
| [thiserror](https://crates.io/crates/thiserror) | MIT OR Apache-2.0 | `gateway`, `ggctl` |
| [thiserror-impl](https://crates.io/crates/thiserror-impl) | MIT OR Apache-2.0 | `gateway`, `ggctl` |
| [thread_local](https://crates.io/crates/thread_local) | MIT OR Apache-2.0 | `gateway` |
| [time](https://crates.io/crates/time) | MIT OR Apache-2.0 | `gateway`, `ggctl` |
| [time-core](https://crates.io/crates/time-core) | MIT OR Apache-2.0 | `gateway`, `ggctl` |
| [time-macros](https://crates.io/crates/time-macros) | MIT OR Apache-2.0 | `gateway`, `ggctl` |
| [tinystr](https://crates.io/crates/tinystr) | Unicode-3.0 | `gateway`, `ggctl` |
| [tinyvec](https://crates.io/crates/tinyvec) | Zlib OR Apache-2.0 OR MIT | `gateway`, `ggctl` |
| [tls_codec](https://crates.io/crates/tls_codec) | Apache-2.0 OR MIT | `gateway` |
| [tls_codec_derive](https://crates.io/crates/tls_codec_derive) | Apache-2.0 OR MIT | `gateway` |
| [tokio](https://crates.io/crates/tokio) | MIT | `gateway`, `ggctl` |
| [tokio-macros](https://crates.io/crates/tokio-macros) | MIT | `gateway`, `ggctl` |
| [tokio-postgres](https://crates.io/crates/tokio-postgres) | MIT OR Apache-2.0 | `gateway` |
| [tokio-postgres-rustls](https://crates.io/crates/tokio-postgres-rustls) | MIT | `gateway` |
| [tokio-rustls](https://crates.io/crates/tokio-rustls) | MIT OR Apache-2.0 | `gateway`, `ggctl` |
| [tokio-stream](https://crates.io/crates/tokio-stream) | MIT | `gateway` |
| [tokio-tungstenite](https://crates.io/crates/tokio-tungstenite) | MIT | `gateway` |
| [tokio-util](https://crates.io/crates/tokio-util) | MIT | `gateway`, `ggctl` |
| [toml_datetime](https://crates.io/crates/toml_datetime) | MIT OR Apache-2.0 | `gateway`, `ggctl` |
| [toml_edit](https://crates.io/crates/toml_edit) | MIT OR Apache-2.0 | `gateway`, `ggctl` |
| [toml_parser](https://crates.io/crates/toml_parser) | MIT OR Apache-2.0 | `gateway`, `ggctl` |
| [tower](https://crates.io/crates/tower) | MIT | `gateway`, `ggctl` |
| [tower-http](https://crates.io/crates/tower-http) | MIT | `gateway`, `ggctl` |
| [tower-layer](https://crates.io/crates/tower-layer) | MIT | `gateway`, `ggctl` |
| [tower-service](https://crates.io/crates/tower-service) | MIT | `gateway`, `ggctl` |
| [tracing](https://crates.io/crates/tracing) | MIT | `gateway`, `ggctl` |
| [tracing-attributes](https://crates.io/crates/tracing-attributes) | MIT | `gateway`, `ggctl` |
| [tracing-core](https://crates.io/crates/tracing-core) | MIT | `gateway`, `ggctl` |
| [tracing-log](https://crates.io/crates/tracing-log) | MIT | `gateway` |
| [tracing-subscriber](https://crates.io/crates/tracing-subscriber) | MIT | `gateway` |
| [try-lock](https://crates.io/crates/try-lock) | MIT | `gateway`, `ggctl` |
| [tungstenite](https://crates.io/crates/tungstenite) | MIT OR Apache-2.0 | `gateway` |
| [typenum](https://crates.io/crates/typenum) | MIT OR Apache-2.0 | `gateway`, `ggctl` |
| [unicase](https://crates.io/crates/unicase) | MIT OR Apache-2.0 | `gateway` |
| [unicode-bidi](https://crates.io/crates/unicode-bidi) | MIT OR Apache-2.0 | `gateway` |
| [unicode-general-category](https://crates.io/crates/unicode-general-category) | Apache-2.0 | `gateway`, `ggctl` |
| [unicode-ident](https://crates.io/crates/unicode-ident) | (MIT OR Apache-2.0) AND Unicode-3.0 | `gateway`, `ggctl` |
| [unicode-normalization](https://crates.io/crates/unicode-normalization) | MIT OR Apache-2.0 | `gateway` |
| [unicode-properties](https://crates.io/crates/unicode-properties) | MIT OR Apache-2.0 | `gateway` |
| [universal-hash](https://crates.io/crates/universal-hash) | MIT OR Apache-2.0 | `gateway` |
| [untrusted](https://crates.io/crates/untrusted) | ISC | `gateway`, `ggctl` |
| [url](https://crates.io/crates/url) | MIT OR Apache-2.0 | `gateway`, `ggctl` |
| [utf8_iter](https://crates.io/crates/utf8_iter) | Apache-2.0 OR MIT | `gateway`, `ggctl` |
| [uuid](https://crates.io/crates/uuid) | Apache-2.0 OR MIT | `gateway` |
| [uuid-simd](https://crates.io/crates/uuid-simd) | MIT | `gateway`, `ggctl` |
| [valuable](https://crates.io/crates/valuable) | MIT | `gateway`, `ggctl` |
| [vcpkg](https://crates.io/crates/vcpkg) | MIT OR Apache-2.0 | `gateway`, `ggctl` |
| [version_check](https://crates.io/crates/version_check) | MIT OR Apache-2.0 | `gateway`, `ggctl` |
| [vsimd](https://crates.io/crates/vsimd) | MIT | `gateway`, `ggctl` |
| [walkdir](https://crates.io/crates/walkdir) | Unlicense OR MIT | `gateway`, `ggctl` |
| [want](https://crates.io/crates/want) | MIT | `gateway`, `ggctl` |
| [wasi](https://crates.io/crates/wasi) | Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT | `gateway`, `ggctl` |
| [wasip2](https://crates.io/crates/wasip2) | Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT | `gateway`, `ggctl` |
| [wasite](https://crates.io/crates/wasite) | Apache-2.0 OR BSL-1.0 OR MIT | `gateway` |
| [wasm-bindgen](https://crates.io/crates/wasm-bindgen) | MIT OR Apache-2.0 | `gateway`, `ggctl` |
| [wasm-bindgen-futures](https://crates.io/crates/wasm-bindgen-futures) | MIT OR Apache-2.0 | `gateway`, `ggctl` |
| [wasm-bindgen-macro](https://crates.io/crates/wasm-bindgen-macro) | MIT OR Apache-2.0 | `gateway`, `ggctl` |
| [wasm-bindgen-macro-support](https://crates.io/crates/wasm-bindgen-macro-support) | MIT OR Apache-2.0 | `gateway`, `ggctl` |
| [wasm-bindgen-shared](https://crates.io/crates/wasm-bindgen-shared) | MIT OR Apache-2.0 | `gateway`, `ggctl` |
| [wasm-streams](https://crates.io/crates/wasm-streams) | MIT OR Apache-2.0 | `gateway`, `ggctl` |
| [web-sys](https://crates.io/crates/web-sys) | MIT OR Apache-2.0 | `gateway`, `ggctl` |
| [web-time](https://crates.io/crates/web-time) | MIT OR Apache-2.0 | `gateway`, `ggctl` |
| [webpki-root-certs](https://crates.io/crates/webpki-root-certs) | CDLA-Permissive-2.0 | `gateway`, `ggctl` |
| [whoami](https://crates.io/crates/whoami) | Apache-2.0 OR BSL-1.0 OR MIT | `gateway` |
| [winapi](https://crates.io/crates/winapi) | MIT OR Apache-2.0 | `gateway` |
| [winapi-i686-pc-windows-gnu](https://crates.io/crates/winapi-i686-pc-windows-gnu) | MIT OR Apache-2.0 | `gateway` |
| [winapi-util](https://crates.io/crates/winapi-util) | Unlicense OR MIT | `gateway`, `ggctl` |
| [winapi-x86_64-pc-windows-gnu](https://crates.io/crates/winapi-x86_64-pc-windows-gnu) | MIT OR Apache-2.0 | `gateway` |
| [windows-link](https://crates.io/crates/windows-link) | MIT OR Apache-2.0 | `gateway`, `ggctl` |
| [windows-result](https://crates.io/crates/windows-result) | MIT OR Apache-2.0 | `gateway` |
| [windows-sys](https://crates.io/crates/windows-sys) | MIT OR Apache-2.0 | `gateway`, `ggctl` |
| [windows-targets](https://crates.io/crates/windows-targets) | MIT OR Apache-2.0 | `gateway`, `ggctl` |
| [windows_aarch64_gnullvm](https://crates.io/crates/windows_aarch64_gnullvm) | MIT OR Apache-2.0 | `gateway`, `ggctl` |
| [windows_aarch64_msvc](https://crates.io/crates/windows_aarch64_msvc) | MIT OR Apache-2.0 | `gateway`, `ggctl` |
| [windows_i686_gnu](https://crates.io/crates/windows_i686_gnu) | MIT OR Apache-2.0 | `gateway`, `ggctl` |
| [windows_i686_gnullvm](https://crates.io/crates/windows_i686_gnullvm) | MIT OR Apache-2.0 | `gateway`, `ggctl` |
| [windows_i686_msvc](https://crates.io/crates/windows_i686_msvc) | MIT OR Apache-2.0 | `gateway`, `ggctl` |
| [windows_x86_64_gnu](https://crates.io/crates/windows_x86_64_gnu) | MIT OR Apache-2.0 | `gateway`, `ggctl` |
| [windows_x86_64_gnullvm](https://crates.io/crates/windows_x86_64_gnullvm) | MIT OR Apache-2.0 | `gateway`, `ggctl` |
| [windows_x86_64_msvc](https://crates.io/crates/windows_x86_64_msvc) | MIT OR Apache-2.0 | `gateway`, `ggctl` |
| [winnow](https://crates.io/crates/winnow) | MIT | `gateway`, `ggctl` |
| [winx](https://crates.io/crates/winx) | Apache-2.0 WITH LLVM-exception | `gateway`, `ggctl` |
| [wit-bindgen](https://crates.io/crates/wit-bindgen) | Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT | `gateway`, `ggctl` |
| [writeable](https://crates.io/crates/writeable) | Unicode-3.0 | `gateway`, `ggctl` |
| [x509-cert](https://crates.io/crates/x509-cert) | Apache-2.0 OR MIT | `gateway` |
| [xxhash-rust](https://crates.io/crates/xxhash-rust) | BSL-1.0 | `gateway` |
| [yaml_serde](https://crates.io/crates/yaml_serde) | MIT OR Apache-2.0 | `gateway` |
| [yoke](https://crates.io/crates/yoke) | Unicode-3.0 | `gateway`, `ggctl` |
| [yoke-derive](https://crates.io/crates/yoke-derive) | Unicode-3.0 | `gateway`, `ggctl` |
| [zerocopy](https://crates.io/crates/zerocopy) | BSD-2-Clause OR Apache-2.0 OR MIT | `gateway`, `ggctl` |
| [zerocopy-derive](https://crates.io/crates/zerocopy-derive) | BSD-2-Clause OR Apache-2.0 OR MIT | `gateway`, `ggctl` |
| [zerofrom](https://crates.io/crates/zerofrom) | Unicode-3.0 | `gateway`, `ggctl` |
| [zerofrom-derive](https://crates.io/crates/zerofrom-derive) | Unicode-3.0 | `gateway`, `ggctl` |
| [zeroize](https://crates.io/crates/zeroize) | Apache-2.0 OR MIT | `gateway`, `ggctl` |
| [zeroize_derive](https://crates.io/crates/zeroize_derive) | Apache-2.0 OR MIT | `gateway`, `ggctl` |
| [zerotrie](https://crates.io/crates/zerotrie) | Unicode-3.0 | `gateway`, `ggctl` |
| [zerovec](https://crates.io/crates/zerovec) | Unicode-3.0 | `gateway`, `ggctl` |
| [zerovec-derive](https://crates.io/crates/zerovec-derive) | Unicode-3.0 | `gateway`, `ggctl` |
| [zmij](https://crates.io/crates/zmij) | MIT | `gateway`, `ggctl` |

## Admin UI

Built into `gateway`, which serves it to the browser.

| Package | License |
| --- | --- |
| [@types/react](https://www.npmjs.com/package/@types/react) | MIT |
| [cookie](https://www.npmjs.com/package/cookie) | MIT |
| [csstype](https://www.npmjs.com/package/csstype) | MIT |
| [react](https://www.npmjs.com/package/react) | MIT |
| [react-dom](https://www.npmjs.com/package/react-dom) | MIT |
| [react-router](https://www.npmjs.com/package/react-router) | MIT |
| [react-router-dom](https://www.npmjs.com/package/react-router-dom) | MIT |
| [scheduler](https://www.npmjs.com/package/scheduler) | MIT |
| [set-cookie-parser](https://www.npmjs.com/package/set-cookie-parser) | MIT |

## Cloudflare Worker

Used only when you deploy to Cloudflare.

| Package | License |
| --- | --- |
| [@cloudflare/containers](https://www.npmjs.com/package/@cloudflare/containers) | MIT OR Apache-2.0 |
