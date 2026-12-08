# HEDnsExtractor API

This API provides a RESTful interface to the HEDnsExtractor tool, allowing you to extract DNS information from Hurricane Electric's BGP Toolkit programmatically.

## Getting Started

### Running the API Server

#### Using Go

```bash
go run cmd/api/api.go
```

#### Using Docker

```bash
# Build the Docker image
docker build -t hednsextractor-api .

# Run the container
docker run -p 127.0.0.1:8080:8080 -e HEDNS_API_TOKEN=change-me hednsextractor-api
```

The API server listens on `127.0.0.1:8080`, so by default it is only reachable from the machine it runs on.

### Configuration

| Environment variable | Default | Description |
|----------------------|---------|-------------|
| `HEDNS_API_ADDR` | `127.0.0.1:8080` | Address to listen on. The Docker image sets `0.0.0.0:8080`. |
| `HEDNS_API_TOKEN` | *(empty)* | When set, every endpoint except the health check requires `Authorization: Bearer <token>`. Set it whenever the API is reachable by anyone but you. |
| `HEDNS_AUTO_RESOLVE` | *(empty)* | Set to `1` to probe the hostnames of every extraction with [httpx](https://github.com/projectdiscovery/httpx) (active scanning, at most 500 hostnames per extraction). |

The server keeps no record of who uses it. Extractions run one at a time; concurrent requests wait in line.

Limits: 1 MiB request body, 50 targets per extraction, 500 hostnames per resolve request. A network with more than 1000 records is split at most 5 levels deep.

## API Endpoints

### Health Check

```
GET /api/v1/health
```

Returns the status of the API server.

**Response:**

```json
{
  "status": "success",
  "message": "HEDnsExtractor API is running"
}
```

### Extract DNS Information

```
POST /api/v1/extract
```

Extract DNS information for the provided targets.

**Request Body:**

```json
{
  "targets": ["example.com", "192.168.1.1", "10.0.0.0/24"],
  "vt_score": 0,
  "vt_api_key": "your-virustotal-api-key",
  "regex": ".*\\.example\\.com"
}
```

| Field | Type | Description |
|-------|------|-------------|
| targets | array | Required. List of domains, IP addresses or networks to analyze (max 50). |
| vt_score | number | Optional. Minimum VirusTotal score to include in results. |
| vt_api_key | string | Optional. Your VirusTotal API key. Required if vt_score is provided. |
| regex | string | Optional. Regular expression to filter results. |

**Response:**

```json
{
  "status": "success",
  "data": {
    "example.com": {
      "IPAddr": "93.184.216.34",
      "PTR": "example.com",
      "Domain": "example.com",
      "VtScore": 0
    }
  },
  "domain_count": 1
}
```

`data` is keyed by hostname. Hostnames come from the A records and from the PTR records of the network (provider auto-generated PTR names are left out).

### Domain history

```
GET  /api/v1/domains/history
POST /api/v1/domains/search    {"regex": "..."}
POST /api/v1/domains/clear
```

Every hostname returned by an extraction since the server started (kept in memory).

### Resolved domains

```
GET  /api/v1/resolved/domains
POST /api/v1/resolved/search   {"regex": "..."}
POST /api/v1/resolved/clear
POST /api/v1/resolved/resolve  {"targets": ["example.com"]}
```

`resolve` probes the given hostnames with httpx, which must be installed on the server.

## Error Responses

The API returns appropriate HTTP status codes and error messages:

```json
{
  "status": "error",
  "message": "Error message here"
}
```

Common error codes:
- 400 Bad Request: Invalid request body, target or regex
- 401 Unauthorized: Missing or invalid API token
- 500 Internal Server Error: Server-side error

## Postman collection

[examples/HEDnsExtractor.postman_collection.json](examples/HEDnsExtractor.postman_collection.json) has a request for every endpoint, with a description, a saved example response and tests. Import it in Postman (**Import** → pick the file), Insomnia or Bruno, or run it from the command line:

```bash
newman run examples/HEDnsExtractor.postman_collection.json --env-var apiToken=$HEDNS_API_TOKEN
```

The collection variables set the server (`baseUrl`), the token (`apiToken`) and the targets (`targetNetwork`, `targetDomain`, `targetIp`).

## Examples

### Extract DNS information for a domain

```bash
curl -X POST http://localhost:8080/api/v1/extract \
  -H "Content-Type: application/json" \
  -d '{"targets": ["example.com"]}'
```

### Extract DNS information with VirusTotal filtering

```bash
curl -X POST http://localhost:8080/api/v1/extract \
  -H "Content-Type: application/json" \
  -d '{
    "targets": ["example.com"],
    "vt_score": 2,
    "vt_api_key": "your-virustotal-api-key"
  }'
```

### Extract DNS information with regex filtering

```bash
curl -X POST http://localhost:8080/api/v1/extract \
  -H "Content-Type: application/json" \
  -d '{
    "targets": ["example.com"],
    "regex": ".*\\.example\\.com"
  }'
```

### With an API token

```bash
curl -X POST http://localhost:8080/api/v1/extract \
  -H "Authorization: Bearer $HEDNS_API_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"targets": ["example.com"]}'
```
