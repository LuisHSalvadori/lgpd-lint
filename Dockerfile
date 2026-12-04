FROM golang:1.24-alpine AS builder

WORKDIR /src
COPY go.mod ./
COPY cmd/ ./cmd/
COPY internal/ ./internal/

RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/lgpd-lint ./cmd/lgpd-lint

FROM scratch
COPY --from=builder /out/lgpd-lint /usr/local/bin/lgpd-lint
ENTRYPOINT ["/usr/local/bin/lgpd-lint"]
