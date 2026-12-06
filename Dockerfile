FROM rust:1-alpine AS builder
RUN apk add --no-cache build-base musl-dev ca-certificates

ENV RUSTFLAGS="-C target-feature=+crt-static"

WORKDIR /build
COPY Cargo.toml Cargo.lock ./
RUN TARGET=$(rustc -vV | sed -n 's/host: //p') && \
    mkdir -p src && \
    echo 'fn main() {}' > src/main.rs && \
    cargo build --release --locked --target "$TARGET" || true

COPY src ./src
RUN TARGET=$(rustc -vV | sed -n 's/host: //p') && \
    touch src/main.rs src/lib.rs && \
    cargo build --release --locked --target "$TARGET" && \
    cp "target/$TARGET/release/cert-provider-for-toit" /cert-provider && \
    mkdir -p /empty-data && \
    chown 65532:65532 /empty-data && \
    chmod 0700 /empty-data

FROM scratch
COPY --from=builder /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
COPY --from=builder --chown=65532:65532 /empty-data /data
COPY --from=builder /cert-provider /cert-provider

USER 65532:65532
EXPOSE 8080
ENTRYPOINT ["/cert-provider"]
