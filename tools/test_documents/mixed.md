# Deployment Guide

## Prerequisites

Access to the production environment requires:

- VPN connection to 192.168.78.0/24
- API key: sk-prod-Rm90UmVhbEJ1dExvb2tzTGlrZU9uZQ
- SSH access to app-server-01 (192.168.78.150)

## Configuration

Create a `.env` file:

```
# Real credentials
PROD_API_KEY=sk-prod-Rm90UmVhbEJ1dExvb2tzTGlrZU9uZQ
DB_PASSWORD=Sup3rS3cretPr0d!

# Infrastructure
APP_HOST=192.168.78.150
DB_HOST=192.168.78.200
PROXY_HOST=192.168.78.10
REGISTRY=192.168.78.181:5000
INTERNAL_DOMAIN=lab.internal
```

## Deployment Steps

1. SSH into the application server:

       ssh admin@192.168.78.150

2. Pull the latest image:

       docker pull 192.168.78.181:5000/myapp:latest

3. Restart the service:

       docker compose up -d

## Monitoring

Dashboard at https://192.168.79.253:3000

## Placeholder Example

For local development, use these example values instead:

    API_KEY=your-api-key-here
    DB_PASSWORD=changeme
