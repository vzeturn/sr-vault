# The program that runs the samples. Context: the root of the repository; see README.md.
FROM docker:29-cli@sha256:cc8dfc3346c62e18fef4a763004e6a4a09edbe23c2796b5a531bc416fea27439 AS docker

FROM rust:1.100.1-slim-trixie@sha256:ad7ede69a91f2774ba938f9beeb7971568f056854f269b7be7b27cfb4d72062e AS build
WORKDIR /src
COPY . .
RUN --mount=type=cache,id=sv-samples-cargo,target=/usr/local/cargo/registry --mount=type=cache,id=sv-samples-target,target=/target \
    CARGO_TARGET_DIR=/target cargo build --locked -p sv-samples --example harness \
 && cp /target/debug/examples/harness /usr/local/bin/harness

FROM rust:1.100.1-slim-trixie@sha256:ad7ede69a91f2774ba938f9beeb7971568f056854f269b7be7b27cfb4d72062e
RUN apt-get update && apt-get install -y --no-install-recommends openssh-client && rm -rf /var/lib/apt/lists/*
COPY --from=docker /usr/local/bin/docker /usr/local/bin/docker
COPY --from=docker /usr/local/libexec/docker/cli-plugins/docker-buildx /usr/local/libexec/docker/cli-plugins/docker-buildx
COPY --from=build /usr/local/bin/harness /usr/local/bin/harness
COPY crates/sv-samples/harness /harness
ENTRYPOINT ["harness"]
