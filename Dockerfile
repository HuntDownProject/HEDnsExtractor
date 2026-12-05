FROM golang:1.24-alpine AS builder

WORKDIR /app

# Copy go mod and sum files
COPY go.mod go.sum ./

# Download dependencies
RUN go mod download

# Copy source code
COPY . .

# Build the API server
RUN CGO_ENABLED=0 GOOS=linux go build -a -installsuffix cgo -o hednsextractor-api ./cmd/api

# Use a smaller image for the final container
FROM alpine:latest

RUN apk --no-cache add ca-certificates

WORKDIR /root/

# Copy the binary from the builder stage
COPY --from=builder /app/hednsextractor-api .

# Expose the API port
EXPOSE 8080

# Inside a container the API has to listen on every interface; publish the
# port only where it should be reachable and set HEDNS_API_TOKEN
ENV HEDNS_API_ADDR=0.0.0.0:8080

# Run the API server
CMD ["./hednsextractor-api"]
