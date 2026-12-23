# The oldest Rust the workspace supports (`rust-version` in Cargo.toml), so this build checks it.
FROM rust:1.89-bookworm AS builder
WORKDIR /app
COPY Cargo.toml Cargo.lock ./
COPY crates ./crates
RUN cargo build --release --locked -j 2 --bin hookrelay

FROM debian:bookworm-slim
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --system --gid 10001 hookrelay \
    && useradd --system --uid 10001 --gid 10001 --no-create-home hookrelay \
    && install -d -o 10001 -g 10001 /data
COPY --from=builder /app/target/release/hookrelay /usr/local/bin/hookrelay
# Listening on 0.0.0.0 requires HOOKRELAY_API_KEY: the server exits without it.
ENV HOOKRELAY_BIND=0.0.0.0:8080
ENV HOOKRELAY_DATABASE_URL=sqlite:///data/hookrelay.sqlite
USER 10001:10001
VOLUME ["/data"]
EXPOSE 8080
ENTRYPOINT ["hookrelay", "serve"]
