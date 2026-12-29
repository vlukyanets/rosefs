# RoseFS server (rosefsd) image: exports the directory mounted at /share
# read-only. See dist/docker/README.md.

# Stage 1: compile. Nothing of it but the binary gets into the image.
FROM rust:1-bookworm AS build
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY crates crates
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/src/target \
    cargo build --release --locked -p rosefs-server \
    && install -Dm755 target/release/rosefsd /out/rosefsd

# Stage 2: the image itself.
FROM debian:bookworm-slim
COPY --from=build /out/rosefsd /usr/bin/rosefsd
COPY dist/docker/entrypoint.sh /usr/local/bin/rosefs-entrypoint
# Not /share: the entrypoint tells by its absence that nothing is mounted there.
RUN mkdir -p /etc/rosefs && chmod 0700 /etc/rosefs
# Config, TLS certificate and token hashes persist here.
VOLUME ["/etc/rosefs"]
EXPOSE 7420
ENTRYPOINT ["/usr/local/bin/rosefs-entrypoint"]
