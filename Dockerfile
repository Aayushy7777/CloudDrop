FROM golang:1.24-alpine AS builder

WORKDIR /src
COPY go.mod main.go ./
COPY static ./static

RUN CGO_ENABLED=0 go build -ldflags="-s -w" -o /clouddrive .

FROM alpine:3.21

RUN apk add --no-cache ca-certificates
COPY --from=builder /clouddrive /usr/local/bin/clouddrive

EXPOSE 9200
ENTRYPOINT ["/usr/local/bin/clouddrive"]
