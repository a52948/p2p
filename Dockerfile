# syntax=docker/dockerfile:1
FROM golang:1.22-alpine AS builder
WORKDIR /src

COPY go.mod go.sum ./
RUN go mod download

COPY cmd/ ./cmd/
COPY internal/ ./internal/

RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/p2p-server ./cmd/server

FROM alpine:3.20
RUN apk add --no-cache ca-certificates tzdata && mkdir -p /data
WORKDIR /app

COPY --from=builder /out/p2p-server /app/p2p-server

VOLUME ["/data"]
EXPOSE 8080

ENTRYPOINT ["/app/p2p-server"]
CMD ["-no-prompt", "-addr", ":8080", "-state", "/data/networks-state.json"]
