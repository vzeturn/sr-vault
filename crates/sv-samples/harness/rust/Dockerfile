FROM rust:1.100.1-slim-trixie@sha256:ad7ede69a91f2774ba938f9beeb7971568f056854f269b7be7b27cfb4d72062e
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates cmake curl && rm -rf /var/lib/apt/lists/* \
 && rustup component add clippy rustfmt
WORKDIR /app
COPY Cargo.toml ./
# Compiles the packages into the image, so that the samples build without a network.
RUN mkdir src && echo 'fn main() {}' >src/main.rs && cargo build && cargo clippy && rm -r src
ENV CARGO_NET_OFFLINE=true
COPY build case /harness/
