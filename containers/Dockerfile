FROM debian:bookworm-slim AS client
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates iproute2 iptables \
    && rm -rf /var/lib/apt/lists/*
ARG TARGETARCH
COPY ${TARGETARCH}/hc-client /usr/local/bin/hc-client
USER 65532:65532
ENTRYPOINT ["/usr/local/bin/hc-client"]
CMD ["-c", "/etc/http-connect/client.toml"]

FROM gcr.io/distroless/static-debian12:nonroot AS server
ARG TARGETARCH
COPY ${TARGETARCH}/hc-server /usr/local/bin/hc-server
USER 65532:65532
ENTRYPOINT ["/usr/local/bin/hc-server"]
CMD ["-c", "/etc/http-connect/server.toml"]
