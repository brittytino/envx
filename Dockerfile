# syntax=docker/dockerfile:1
# Compile on the builder's own CPU and cross-compile for the target: minutes faster than emulating ARM.
FROM --platform=$BUILDPLATFORM golang:1.26-alpine AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
ARG VERSION=dev TARGETOS TARGETARCH
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH go build -trimpath -ldflags="-s -w -X github.com/brittytino/envx/internal/brand.Version=${VERSION}" -o /out/envx . \
 && mkdir -p /out/data

# Final image: just the static binary (~15 MB). No shell, no package manager.
FROM scratch
COPY --from=build /out/envx /envx
# needed for HTTPS to GitHub, webhooks and SMTP
COPY --from=build /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
COPY --from=build --chown=65532:65532 /out/data /data
USER 65532:65532
# a checked copy of the database every day, the last 7 are kept. Copy that folder to another machine as well
ENV ENVX_DATA_DIR=/data ENVX_ADDR=:8080 ENVX_BACKUP_DIR=/data/backups
VOLUME /data
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=8s --start-period=20s CMD ["/envx", "healthcheck"]
ENTRYPOINT ["/envx", "server"]
