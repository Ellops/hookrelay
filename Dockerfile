FROM rust:1.85-bookworm AS builder
WORKDIR /app
COPY Cargo.toml Cargo.lock ./
COPY crates ./crates
RUN cargo build --release -j 2 --bin hookrelay

FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates && rm -rf /var/lib/apt/lists/*
COPY --from=builder /app/target/release/hookrelay /usr/local/bin/hookrelay
ENV HOOKRELAY_BIND=0.0.0.0:8080
ENV HOOKRELAY_DATABASE_URL=sqlite:///data/hookrelay.sqlite
VOLUME ["/data"]
EXPOSE 8080
ENTRYPOINT ["hookrelay", "serve"]
