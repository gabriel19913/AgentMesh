# Multi-stage non-root Dockerfile for AgentMesh Daemon and Blind Relay
FROM rust:1.100-slim-bookworm AS builder
WORKDIR /src
COPY . .
RUN cargo build --release --bin agentmesh --bin agentmesh-relay

FROM debian:bookworm-slim AS runtime-base
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && useradd -r -u 10001 -m agentmesh
USER agentmesh

FROM runtime-base AS daemon
COPY --from=builder /src/target/release/agentmesh /usr/local/bin/agentmesh
VOLUME ["/var/lib/agentmesh"]
EXPOSE 7420/tcp 7421/udp
ENTRYPOINT ["/usr/local/bin/agentmesh"]
CMD ["--headless", "--data-dir", "/var/lib/agentmesh", "daemon", "--bind", "127.0.0.1:7420", "--log-format", "json"]

FROM runtime-base AS relay
COPY --from=builder /src/target/release/agentmesh-relay /usr/local/bin/agentmesh-relay
EXPOSE 8443/tcp
ENTRYPOINT ["/usr/local/bin/agentmesh-relay"]
CMD ["--bind", "0.0.0.0:8443", "--log-format", "json"]
