FROM golang:1.23-alpine AS builder
WORKDIR /src
COPY go.mod main.go ./
RUN go mod tidy && CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /mtc-relay .

FROM alpine:3.20
RUN apk add --no-cache ca-certificates
COPY --from=builder /mtc-relay /usr/local/bin/mtc-relay
EXPOSE 7860
ENTRYPOINT ["/usr/local/bin/mtc-relay"]
