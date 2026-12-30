# Build from the repository root:
#   docker build -f crates/witness/deploy/Dockerfile -t sealstone-witness .
FROM rust:1.100-bookworm AS build
WORKDIR /src
COPY . .
RUN cargo build --release --locked -p sealstone-witness

FROM gcr.io/distroless/cc-debian12:nonroot
COPY --from=build /src/target/release/sealstone-witness /usr/local/bin/sealstone-witness
# /data holds witness.toml, the key files and state.db. Mount a persistent
# volume there; never replace it with an older copy.
VOLUME ["/data"]
EXPOSE 7380
USER nonroot
ENTRYPOINT ["/usr/local/bin/sealstone-witness"]
CMD ["serve", "--config", "/data/witness.toml"]
