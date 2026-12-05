#!/bin/bash

# Script to run the HEDnsExtractor Web App

# Check if Go is installed
if ! command -v go &> /dev/null; then
    echo "Error: Go is not installed or not in PATH"
    exit 1
fi

# Check if the API server is already running
if nc -z localhost 8080 2>/dev/null; then
    echo "API server is already running on port 8080"
else
    echo "Starting API server on port 8080..."
    # Start the API server in the background
    go run cmd/api/api.go &
    API_PID=$!
    
    # Wait for the API server to start
    echo "Waiting for API server to start..."
    while ! nc -z localhost 8080 2>/dev/null; do
        sleep 0.1
    done
    echo "API server started successfully!"
fi

# Start the web app
echo "Starting Web App on port 3000..."
go run cmd/webapp/webapp.go

# If we started the API server, kill it when the script exits
if [ -n "$API_PID" ]; then
    kill $API_PID
fi
