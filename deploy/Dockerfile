# Sealstone server and witness. Linux only.
#   docker build -f deploy/Dockerfile -t sealstone .
FROM rust:1.100-bookworm AS build
WORKDIR /src
COPY . .
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/src/target \
    cargo build --release --locked -p sealstone-server -p sealstone-witness \
 && mkdir -p /out \
 && cp target/release/sealstone-server target/release/sealstone-witness /out/

# Distroless: no shell, no package manager, runs as an unprivileged user.
FROM gcr.io/distroless/cc-debian12:nonroot
COPY --from=build /out/ /usr/local/bin/
USER nonroot:nonroot
EXPOSE 8080
ENTRYPOINT ["/usr/local/bin/sealstone-server"]
CMD ["serve"]
