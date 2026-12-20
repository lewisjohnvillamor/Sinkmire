# Sinkmire container image.  docker build -t sinkmire .
FROM rust:1-alpine AS build
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY src ./src
RUN cargo build --release --locked

FROM alpine:3
# curl is only used to deliver webhook alerts
RUN apk add --no-cache curl && mkdir -p /var/lib/sinkmire && chown 65534:65534 /var/lib/sinkmire
COPY --from=build /src/target/release/sinkmire /usr/local/bin/sinkmire
USER 65534:65534
VOLUME /var/lib/sinkmire
EXPOSE 8101
HEALTHCHECK --interval=30s --timeout=3s --start-period=5s CMD ["sinkmire", "health"]
ENTRYPOINT ["sinkmire"]
CMD ["run", "-c", "/etc/sinkmire/config.toml"]
