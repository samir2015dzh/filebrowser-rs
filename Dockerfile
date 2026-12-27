FROM rust:1-alpine AS build
RUN apk add --no-cache musl-dev
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
# 先单独编译依赖，改源码时可以用上缓存。
RUN mkdir src && echo 'fn main() {}' > src/main.rs && cargo build --release --locked && rm -r src
COPY src src
COPY web web
RUN touch src/main.rs && cargo build --release --locked

FROM scratch
COPY --from=build /src/target/release/filebrowser-rs /filebrowser-rs
ENV FB_ROOT=/srv FB_DATA=/data
VOLUME /data
EXPOSE 8080
HEALTHCHECK --interval=60s --timeout=5s --start-period=10s CMD ["/filebrowser-rs", "health"]
ENTRYPOINT ["/filebrowser-rs"]
