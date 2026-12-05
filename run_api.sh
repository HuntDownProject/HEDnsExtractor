#!/bin/bash

# Script to run the HEDnsExtractor API server

# Check if Go is installed
if ! command -v go &> /dev/null; then
    echo "Error: Go is not installed or not in PATH"
    exit 1
fi

# Build and run the API server
echo "Starting HEDnsExtractor API server..."
go run cmd/api/api.go
