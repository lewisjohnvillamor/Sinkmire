# Build:  docker build -f deploy/Dockerfile -t sinkmire .
FROM rust:1-alpine AS build
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY src ./src
RUN cargo build --release

# curl is only used to deliver webhook alerts
FROM alpine:3
RUN apk add --no-cache curl
COPY --from=build /src/target/release/sinkmire /usr/local/bin/sinkmire
USER 65534:65534
ENTRYPOINT ["/usr/local/bin/sinkmire"]
CMD ["run", "-c", "/etc/sinkmire/config.toml"]
