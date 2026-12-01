FROM --platform=$BUILDPLATFORM alpine AS certs
RUN apk add --no-cache ca-certificates

FROM gcr.io/distroless/base-nossl-debian13:nonroot
COPY --from=certs /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt

ENV HOME=/home/nonroot

ARG TARGETPLATFORM
COPY $TARGETPLATFORM/tls-override /app/tls-override
WORKDIR /app
ENTRYPOINT ["/app/tls-override"]
