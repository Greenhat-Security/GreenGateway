# syntax=docker/dockerfile:1@sha256:ecfaec9ed6d810b56388c508f4121597bfbba70d41a6dfeee4d8cad5f295fc32

FROM node:26.15.1-bookworm-slim@sha256:91800df00693b328158b9ed5ed77eb28d63afdba500fed37789eed57dc17e214 AS node

FROM rust:1.100.1-slim-bookworm@sha256:e7e97f5b70b6b2ddad4aa07a235d2cf56863618ea254483aebf9e93fbac6f3bc AS builder

COPY --from=node /usr/local/bin/node /usr/local/bin/node
COPY --from=node /usr/local/lib/node_modules /usr/local/lib/node_modules
RUN ln -s ../lib/node_modules/npm/bin/npm-cli.js /usr/local/bin/npm \
    && ln -s ../lib/node_modules/npm/bin/npx-cli.js /usr/local/bin/npx

WORKDIR /app

COPY Cargo.toml Cargo.lock rust-toolchain.toml ./
COPY .node-version .npm-version build-tools.json npm-script-policy.json ./
COPY scripts/npm-script-policy.mjs scripts/npm-script-policy.mjs
RUN test "$(node --version)" = "v$(cat .node-version)" \
    && test "$(npm --version)" = "$(cat .npm-version)" \
    && rustc --version | grep -E '^rustc 1\.100\.1 '
COPY gateway/Cargo.toml gateway/Cargo.toml
# Cargo loads the whole workspace, so every member's manifest must be here.
# The image ships only the gateway: `ggctl`, the operator CLI, keeps a stub
# target and is never built into it. The stub `gateway-config` library is
# cleaned after the dependency build because a copied source file can be older
# than the stub's artifacts, which Cargo's modification-time check would take
# as fresh.
COPY gateway-config/Cargo.toml gateway-config/Cargo.toml
COPY ggctl/Cargo.toml ggctl/Cargo.toml

RUN mkdir -p gateway/src gateway-config/src ggctl/src \
    && printf 'fn main() {}\n' > gateway/src/main.rs \
    && : > gateway-config/src/lib.rs \
    && printf 'fn main() {}\n' > ggctl/src/main.rs \
    && cargo build --locked --release -p gateway \
    && cargo clean --locked --release -p gateway-config \
    && rm -rf gateway/src gateway-config/src

COPY admin-ui admin-ui
COPY docs/schemas docs/schemas
COPY docs/openapi docs/openapi
COPY gateway-config gateway-config
COPY gateway gateway

RUN cargo build --locked --release -p gateway

# Rustls handles TLS; Gateway links only glibc and libgcc on Linux. Extract
# the two official Debian 13 GCC runtime packages into a data-only overlay,
# including their complete package metadata. No maintainer scripts execute.
ADD --checksum=sha256:3c71917b490d1a17aed43196a2787a256ecf060526cdb20216a74bedc061b150 \
    https://deb.debian.org/debian/pool/main/g/gcc-14/libgcc-s1_14.2.0-19_amd64.deb /tmp/libgcc-s1.deb
ADD --checksum=sha256:5b6825de4263824b78c4c51f6476414f3b4e89c2ab63e81dc8b9b5501e867cf6 \
    https://deb.debian.org/debian/pool/main/g/gcc-14/gcc-14-base_14.2.0-19_amd64.deb /tmp/gcc-14-base.deb
RUN mkdir -p /tmp/runtime-gcc/var/lib/dpkg/status.d \
    && for package in libgcc-s1 gcc-14-base; do \
        test "$(dpkg-deb --field /tmp/$package.deb Package)" = "$package" \
        && test "$(dpkg-deb --field /tmp/$package.deb Version)" = 14.2.0-19 \
        && test "$(dpkg-deb --field /tmp/$package.deb Architecture)" = amd64 \
        && dpkg-deb --extract /tmp/$package.deb /tmp/runtime-gcc \
        && dpkg-deb --control /tmp/$package.deb /tmp/control-$package \
        && cp /tmp/control-$package/control /tmp/runtime-gcc/var/lib/dpkg/status.d/$package \
        && cp /tmp/control-$package/md5sums /tmp/runtime-gcc/var/lib/dpkg/status.d/$package.md5sums \
        || exit 1; \
    done

# The license texts of what the gateway is built from. The Rust project ships
# the standard library's own with the compiler.
COPY LICENSE THIRD_PARTY_NOTICES.txt /tmp/notices/
RUN cp "$(rustc --print sysroot)/share/doc/rust/COPYRIGHT-library.html" /tmp/notices/RUST_STANDARD_LIBRARY.html

# Preserve the deployed UID/GID and home without shipping account-management
# tools. These are data files only; no builder libraries enter the runtime.
RUN printf 'root:x:0:0:root:/root:/sbin/nologin\ngreengateway:x:10001:10001::/nonexistent:/sbin/nologin\n' > /tmp/runtime-passwd \
    && printf 'root:x:0:\ngreengateway:x:10001:\n' > /tmp/runtime-group

# Debian 13 glibc supports the older builder ABI. The supported no-SSL base
# keeps CA roots, NSS/DNS, fixed timezone data and scanner-visible metadata.
# Shells, apt, curl, Perl, mount tools and unused OpenSSL are absent.
FROM gcr.io/distroless/base-nossl-debian13:nonroot@sha256:a6d287ece9070d33e24682f426e24c95f3ee30ca5a5ffc0826d6be87aba0441b AS runtime

COPY --from=builder /tmp/runtime-gcc/ /
COPY --from=builder /app/target/release/gateway /usr/local/bin/gateway
COPY --from=builder /tmp/notices/ /usr/share/doc/greengateway/
COPY --from=builder /tmp/runtime-passwd /etc/passwd
COPY --from=builder /tmp/runtime-group /etc/group

# No gateway setting may be set here: a gateway that starts from a bundle or a
# ledger refuses every one of them. It listens on 0.0.0.0:8080 by default.
ENV HOME=/nonexistent
WORKDIR /

EXPOSE 8080

HEALTHCHECK --interval=30s --timeout=3s --start-period=5s --retries=3 \
    CMD ["/usr/local/bin/gateway", "healthcheck", "http://127.0.0.1:8080/livez"]

USER 10001:10001

ENTRYPOINT ["/usr/local/bin/gateway"]
