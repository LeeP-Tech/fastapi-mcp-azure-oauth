# Weather MCP Server Demo

A minimal FastAPI MCP server that exposes US weather data from [api.weather.gov](https://api.weather.gov)
(free, no API key required), protected with Azure AD Bearer token validation via `fastapi-mcp-azure-oauth`.

## Running locally

```bash
pip install -r demo/weather_mcp_server/requirements.txt

# Set your Azure AD credentials as environment variables
export AZURE_CLIENT_ID="xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx"
export AZURE_TENANT_ID="yyyyyyyy-yyyy-yyyy-yyyy-yyyyyyyyyyyy"
export AZURE_CLIENT_SECRET="your-client-secret"

# Optional
export PUBLIC_BASE_URL="https://weather-mcp.example.com"          # public URL of this server (required unless serving on localhost)
export AZURE_ALLOWED_TENANT_IDS="yyyyyyyy-yyyy-yyyy-yyyy-yyyyyyyyyyyy"  # defaults to AZURE_TENANT_ID
export ALLOWED_REDIRECT_URIS="https://your-client.example.com/callback" # URIs /register may enrol
export AZURE_APP_ID_URI="https://weather-mcp.example.com/mcp"     # Application ID URI; see the main README's "Connecting MCP clients"

uvicorn demo.weather_mcp_server.server:app --reload
```

The server will be available at `http://localhost:8000`, with the MCP endpoint at `/mcp`.

The demo uses the MCP Python SDK 2.x (`MCPServer`). The endpoint only accepts requests whose
`Host` header matches `PUBLIC_BASE_URL` (or localhost when it is unset), to block DNS rebinding.

To check the server end to end without Azure AD credentials:

```bash
python -m demo.weather_mcp_server.smoke_test
```

## Available MCP tools

| Tool | Description |
|---|---|
| `get_weather_alerts` | Active alerts for a US state (e.g. `CA`, `TX`) |
| `get_weather_forecast` | Multi-period forecast for a lat/lon coordinate |

## Connecting from Copilot Studio

Point Copilot Studio at `https://your-server/mcp` and it will autodiscover the OAuth endpoints via `/.well-known/`.

The server never returns its client secret. Enter the client ID and secret in Copilot Studio's
connector configuration yourself, and add Copilot Studio's redirect URI either directly in the
Azure AD app registration or via `ALLOWED_REDIRECT_URIS`.

Only tokens from `AZURE_ALLOWED_TENANT_IDS` that carry the `access_as_user` scope are accepted.
