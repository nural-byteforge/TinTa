FROM golang:1.21-alpine AS builder
WORKDIR /app
COPY go.mod ./
RUN go mod download
COPY *.go ./
RUN CGO_ENABLED=0 GOOS=linux go build -ldflags="-s -w" -o tinta-relay .

FROM alpine:3.19
COPY --from=builder /app/tinta-relay /tinta-relay
EXPOSE 8080
ENTRYPOINT ["/tinta-relay"]
