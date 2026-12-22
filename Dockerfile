# syntax=docker/dockerfile:1
FROM golang:1.26-alpine AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/envx . \
 && mkdir -p /out/data

# Final image: just the static binary (~15 MB). No shell, no package manager.
FROM scratch
COPY --from=build /out/envx /envx
COPY --from=build --chown=65532:65532 /out/data /data
USER 65532:65532
ENV ENVX_DATA_DIR=/data ENVX_ADDR=:8080
VOLUME /data
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=3s CMD ["/envx", "healthcheck"]
ENTRYPOINT ["/envx", "server"]
