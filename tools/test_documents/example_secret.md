# Configuration Guide

## Setting Up API Keys

To configure your API key, set the following environment variable:

    export API_KEY=your-api-key-here

Or in a `.env` file:

    API_KEY=REPLACE_ME_WITH_YOUR_KEY

## Example Configuration

```yaml
# config.yaml
service:
  name: my-app
  api_key: ${API_KEY}
  secret: "changeme"
  token: "xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"
  password: "P@ssw0rd123!"
```

These are placeholder values. Replace them with your actual credentials
before deploying.

## Database Example

    DATABASE_URL=postgresql://user:password@localhost:5432/mydb

This is a local development example. Do not use in production.
