# Dockerfile
FROM golang:1.26-alpine AS builder
WORKDIR /app
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 GOOS=linux go build -o /mbison-auth ./cmd/auth

FROM alpine:3.21
RUN apk --no-cache add ca-certificates tzdata
COPY --from=builder /mbison-auth /usr/local/bin/mbison-auth
EXPOSE 8081
ENTRYPOINT ["/usr/local/bin/mbison-auth"]