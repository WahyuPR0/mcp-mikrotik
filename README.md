# MCP MikroTik RouterOS

Model Context Protocol (MCP) Server for managing MikroTik RouterOS devices seamlessly with AI assistants (Google Antigravity, Gemini Spark, Claude Desktop, Cursor).

---

## Features

- **Router Identity & Diagnostics**:
  - `mikrotik_get_identity`: Router hostname and system identity.
  - `mikrotik_get_resources`: CPU load, RAM usage, HDD, RouterOS version, and uptime.
- **Interfaces & Networking**:
  - `mikrotik_get_interfaces`: Status of all Ethernet, Bridge, SFP, and VLAN interfaces with RX/TX statistics.
  - `mikrotik_get_ip_addresses`: All assigned IP addresses, subnets, and interfaces.
  - `mikrotik_get_routes`: Full routing table, default gateways, and failover distance status.
  - `mikrotik_get_dhcp_leases`: Connected DHCP clients, MAC addresses, and hostnames.
- **Firewall & Security**:
  - `mikrotik_get_firewall`: Inspect Filter, NAT, Mangle, Raw rules, and Address Lists.
  - `mikrotik_get_dns`: DNS server configurations, cache, and static sinkhole entries.
- **Operations & Management**:
  - `mikrotik_ping`: Test network reachability and packet loss directly from the router.
  - `mikrotik_get_logs`: Live system logs for auditing and troubleshooting.
  - `mikrotik_run_command`: Execute RouterOS API menus. Read-only by default (only `.../print`); set `MCP_ALLOW_WRITE=true` to allow writes.
- **Port & Subnet Scanning** (runs from the machine hosting this server, not through RouterOS):
  - `scan_ports`: TCP connect scan of one host (IPv4 or hostname); any port list or range up to `1-65535`.
  - `scan_subnet`: Discover hosts with open ports on an IPv4 subnet (`/24` max, 65536 probes per call).

---

## Installation

```bash
cd C:\Project\mcp-mikrotik
yarn install
yarn build
```

---

## Configuration (`.env`)

Create a `.env` file based on `.env.example`:

```env
MIKROTIK_HOST=192.168.88.1
MIKROTIK_USER=admin
MIKROTIK_PASSWORD=your_password
MIKROTIK_PORT=2022
PORT=2024

TIMEZONE=Asia/Jakarta
MCP_TOKEN=your_secure_token          # required for HTTP mode
MCP_CLIENT_ID=mcp-mikrotik-client    # optional OAuth
MCP_CLIENT_SECRET=your_client_secret
MCP_REDIRECT_URIS=http://127.0.0.1:3000/callback
MCP_CORS_ORIGINS=                    # empty = CORS disabled
MCP_ALLOW_WRITE=false                # read-only RouterOS commands by default
MCP_SCAN_ALLOW=*                     # "*" = any IPv4 (default), or CIDR list to restrict
```

---

## Running the Server

### 1. HTTP / SSE / Streamable HTTP Mode (for Gemini Spark & Remote AI)

```bash
yarn start
```

### 2. Stdio Mode (for Local Claude Desktop & Antigravity)

```bash
node build/index.js --stdio
```

---

## Client Integration

### Claude Desktop (`claude_desktop_config.json`)

```json
{
  "mcpServers": {
    "mcp-mikrotik": {
      "command": "node",
      "args": ["C:/Project/mcp-mikrotik/build/index.js", "--stdio"],
      "env": {
        "MIKROTIK_HOST": "192.168.10.1",
        "MIKROTIK_USER": "wtl",
        "MIKROTIK_PASSWORD": "your_password",
        "MIKROTIK_PORT": "2022"
      }
    }
  }
}
```

### Google Antigravity IDE (`mcp_config.json`)

```json
{
  "mcpServers": {
    "mcp-mikrotik": {
      "serverUrl": "http://127.0.0.1:2024/sse",
      "headers": { "Authorization": "Bearer YOUR_MCP_TOKEN" }
    }
  }
}
```

### Google Gemini Spark (Mobile & Web)

1. **URL Server MCP**: `https://your-domain.com/mcp`
2. **Client ID**: Value of `MCP_CLIENT_ID` in `.env`
3. **Client Secret**: Value of `MCP_CLIENT_SECRET` in `.env`

---

## License

MIT License &copy; WahyuPR0
