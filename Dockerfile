FROM alpine:3 AS certs
FROM scratch
COPY --from=certs /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
ARG TARGETARCH
COPY --chmod=0555 dist/aof-linux-${TARGETARCH} /aof
USER 65532:65532
ENV AOF_ADDR=0.0.0.0:8080
EXPOSE 8080
ENTRYPOINT ["/aof"]
