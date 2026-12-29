# syntax=docker/dockerfile:1.7

# Base chef image pinned to Rust 1.100+ on Alpine (musl)
FROM lukemathwalker/cargo-chef:latest-rust-1.100.1-alpine AS chef
WORKDIR /app
RUN apk add --no-cache musl-dev pkgconfig

# Stage 1: Compute dependency recipe
FROM chef AS planner
COPY Cargo.toml Cargo.lock ./
COPY crates ./crates
RUN cargo chef prepare --recipe-path recipe.json

# Stage 2: Build statically-linked musl release binary (--locked, ADR-0007, ADR-0012)
FROM chef AS builder
ENV CARGO_TARGET_X86_64_UNKNOWN_LINUX_MUSL_RUSTFLAGS="-C target-feature=+crt-static"
ENV CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_RUSTFLAGS="-C target-feature=+crt-static"
COPY --from=planner /app/recipe.json recipe.json
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/usr/local/cargo/git \
    --mount=type=cache,target=/app/target \
    TARGET="$(rustc -vV | awk '/^host:/ {print $2}')" && \
    cargo chef cook --release --target "$TARGET" --recipe-path recipe.json

COPY Cargo.toml Cargo.lock README.md ./
COPY crates ./crates
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/usr/local/cargo/git \
    --mount=type=cache,target=/app/target \
    TARGET="$(rustc -vV | awk '/^host:/ {print $2}')" && \
    cargo build --release --locked --target "$TARGET" --bin hiss-mcp && \
    cp "/app/target/$TARGET/release/hiss-mcp" /usr/local/bin/hiss-mcp && \
    strip /usr/local/bin/hiss-mcp

# Stage 3: Format, Clippy, and Workspace Tests (--locked)
FROM chef AS test
RUN rustup component add rustfmt clippy
COPY --from=planner /app/recipe.json recipe.json
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/usr/local/cargo/git \
    --mount=type=cache,target=/app/target \
    cargo chef cook --tests --recipe-path recipe.json

COPY Cargo.toml Cargo.lock README.md ./
COPY crates ./crates
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/usr/local/cargo/git \
    --mount=type=cache,target=/app/target \
    cargo fmt --all -- --check && \
    cargo clippy --locked --workspace --all-targets -- -D warnings && \
    cargo test --locked --workspace

# Stage 4: Supply-Chain Auditing (cargo-audit + cargo-deny, ADR-0012)
FROM chef AS audit
RUN apk add --no-cache ca-certificates
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/usr/local/cargo/git \
    --mount=type=cache,target=/tmp/audit-target \
    CARGO_TARGET_DIR=/tmp/audit-target cargo install --locked cargo-audit cargo-deny
RUN apk add --no-cache git

COPY Cargo.toml Cargo.lock deny.toml README.md ./
COPY crates ./crates
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/tmp/advisory-cache \
    cargo audit --db /tmp/advisory-cache/advisory-db && \
    cargo deny check

# Stage 5: Export standalone static Linux binary (`docker build --target export-bin --output type=local,dest=./dist .`)
FROM scratch AS export-bin
COPY --from=builder /usr/local/bin/hiss-mcp /hiss-mcp

# Stage 6: Minimal distroless non-root container runtime (ADR-0014: zero shell, zero OS packages)
FROM gcr.io/distroless/static-debian12:nonroot AS runtime
COPY --from=builder /usr/local/bin/hiss-mcp /usr/local/bin/hiss-mcp

USER nonroot:nonroot
WORKDIR /home/nonroot
ENTRYPOINT ["/usr/local/bin/hiss-mcp"]
CMD ["serve"]
