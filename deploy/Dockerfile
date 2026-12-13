FROM rust:1.100.1 AS source-build

ARG BIN
WORKDIR /workspace

RUN apt-get update \
    && apt-get install -y --no-install-recommends cmake pkg-config libssl-dev \
    && rm -rf /var/lib/apt/lists/*

COPY . .
RUN RAMFLUX_PRODUCTION_BUILD=1 cargo build --locked --release --bin "${BIN}"

FROM debian:trixie-slim AS source-runtime

ARG BIN
ARG RAMFLUX_PRODUCT_VERSION
ARG RAMFLUX_PRODUCT_REVISION
ENV RAMFLUX_BIN="${BIN}"
LABEL org.opencontainers.image.version="${RAMFLUX_PRODUCT_VERSION}"
LABEL org.opencontainers.image.revision="${RAMFLUX_PRODUCT_REVISION}"

COPY --from=source-build /workspace/target/release/${BIN} /usr/local/bin/${BIN}
RUN apt-get update \
    && apt-get install -y --no-install-recommends libssl3t64 ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && chmod +x "/usr/local/bin/${BIN}" \
    && ln -s "/usr/local/bin/${BIN}" /usr/local/bin/ramflux-service
ENTRYPOINT ["/usr/local/bin/ramflux-service"]

FROM debian:trixie-slim AS prebuilt-runtime

ARG BIN
ARG RAMFLUX_PRODUCT_VERSION
ARG RAMFLUX_PRODUCT_REVISION
ENV RAMFLUX_BIN="${BIN}"
LABEL org.opencontainers.image.version="${RAMFLUX_PRODUCT_VERSION}"
LABEL org.opencontainers.image.revision="${RAMFLUX_PRODUCT_REVISION}"

COPY target/release/${BIN} /usr/local/bin/${BIN}
RUN apt-get update \
    && apt-get install -y --no-install-recommends libssl3t64 ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && chmod +x "/usr/local/bin/${BIN}" \
    && ln -s "/usr/local/bin/${BIN}" /usr/local/bin/ramflux-service
ENTRYPOINT ["/usr/local/bin/ramflux-service"]
