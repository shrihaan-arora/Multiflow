# Multi-stage Linux build & runtime image for Multiflow Relay (Milestone 11)
# Targets x86_64 and arm64 Ubuntu 24.04 LTS cleanly without macOS binary contamination.
FROM rust:1.83-bookworm AS builder
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY src ./src
RUN cargo test --locked && cargo build --release --locked

FROM ubuntu:24.04
RUN useradd --system --home-dir /etc/multiflow --shell /usr/sbin/nologin multiflow \
    && mkdir -p /etc/multiflow \
    && chown -R multiflow:multiflow /etc/multiflow \
    && chmod 0700 /etc/multiflow
COPY --from=builder /src/target/release/multiflow-relay /usr/local/bin/multiflow-relay
USER multiflow
EXPOSE 5895/udp
ENTRYPOINT ["/usr/local/bin/multiflow-relay"]
CMD ["serve", "--config", "/etc/multiflow/relay.json"]
