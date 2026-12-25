FROM --platform=$BUILDPLATFORM docker.io/library/alpine AS certs
RUN apk add --no-cache ca-certificates && mkdir -p /cache/home/nonroot/.cache && chown -R 65532:65532 /cache/home/nonroot

FROM gcr.io/distroless/base-nossl-debian13:nonroot
COPY --from=certs /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
COPY --from=certs --chown=65532:65532 /cache/home/nonroot /home/nonroot

ENV HOME=/home/nonroot

ARG TARGETPLATFORM
COPY $TARGETPLATFORM/tls-override /app/tls-override
WORKDIR /app
USER 65532:65532
ENTRYPOINT ["/app/tls-override"]
