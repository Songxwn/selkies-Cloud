# syntax=docker/dockerfile:1

FROM rust:1-bookworm AS builder
WORKDIR /src
COPY Cargo.toml ./
COPY src ./src
COPY web ./web
COPY migrations.sql ./
RUN cargo build --release

FROM debian:bookworm-slim

ARG KUBECTL_VERSION=v1.32.4
RUN apt-get update && apt-get install -y --no-install-recommends \
        ca-certificates curl docker.io tzdata \
    && curl -fsSL -o /usr/local/bin/kubectl \
        "https://dl.k8s.io/release/${KUBECTL_VERSION}/bin/linux/$(dpkg --print-architecture)/kubectl" \
    && chmod 0755 /usr/local/bin/kubectl \
    && apt-get clean && rm -rf /var/lib/apt/lists/*

COPY --from=builder /src/target/release/selkies-cloud /usr/local/bin/selkies-cloud

ENV SC_DATA_DIR=/var/lib/selkies-cloud \
    SC_PORT=8443 \
    SC_BIND=0.0.0.0 \
    RUST_LOG=selkies_cloud=info

RUN mkdir -p /var/lib/selkies-cloud
VOLUME ["/var/lib/selkies-cloud"]

EXPOSE 8443
# Desktop TLS proxy ports (host networking is recommended, so this is informational).
EXPOSE 20000-40000

HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
    CMD curl -fsSk -o /dev/null "https://127.0.0.1:${SC_PORT}/api/health" || exit 1

ENTRYPOINT ["/usr/local/bin/selkies-cloud"]