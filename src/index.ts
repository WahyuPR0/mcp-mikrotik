import { Server } from "@modelcontextprotocol/sdk/server/index.js";
import { SSEServerTransport } from "@modelcontextprotocol/sdk/server/sse.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { StreamableHTTPServerTransport } from "@modelcontextprotocol/sdk/server/streamableHttp.js";
import {
  CallToolRequestSchema,
  ErrorCode,
  ListToolsRequestSchema,
  ListPromptsRequestSchema,
  GetPromptRequestSchema,
  McpError,
  LATEST_PROTOCOL_VERSION,
  SUPPORTED_PROTOCOL_VERSIONS,
} from "@modelcontextprotocol/sdk/types.js";
import { RouterOSAPI } from "routeros-client";
import express from "express";
import cors from "cors";
import crypto from "node:crypto";
import dotenv from "dotenv";
import { log, color } from "./logger.js";
import { clampTimeout, createGate, expandCidr, inScope, parsePorts, resolveInScope, scanHost } from "./scanner.js";

dotenv.config();

const MIKROTIK_HOST = process.env.MIKROTIK_HOST || "192.168.88.1";
const MIKROTIK_USER = process.env.MIKROTIK_USER || "admin";
const MIKROTIK_PASSWORD = process.env.MIKROTIK_PASSWORD || "";
const MIKROTIK_PORT = parseInt(process.env.MIKROTIK_PORT || "2022", 10);
const PORT = parseInt(process.env.PORT || "2024", 10);

// Auth config: everything comes from env, no default credentials exist.
const MCP_TOKEN = process.env.MCP_TOKEN || "";
const OAUTH_CLIENT_ID = process.env.MCP_CLIENT_ID || "";
const OAUTH_CLIENT_SECRET = process.env.MCP_CLIENT_SECRET || "";
const OAUTH_ENABLED = Boolean(OAUTH_CLIENT_ID && OAUTH_CLIENT_SECRET);
const REDIRECT_URIS = (process.env.MCP_REDIRECT_URIS || "").split(",").map(s => s.trim()).filter(Boolean);
const CORS_ORIGINS = (process.env.MCP_CORS_ORIGINS || "").split(",").map(s => s.trim()).filter(Boolean);
const ALLOW_WRITE = process.env.MCP_ALLOW_WRITE === "true";

function sameSecret(a: string, b: string): boolean {
  const ab = Buffer.from(a), bb = Buffer.from(b);
  return ab.length === bb.length && crypto.timingSafeEqual(ab, bb);
}

function maskArgs(value: any): any {
  if (Array.isArray(value)) return value.map(maskArgs);
  if (value && typeof value === "object") {
    return Object.fromEntries(Object.entries(value).map(([k, v]) => [k, /pass|secret|token|code|key/i.test(k) ? "***" : maskArgs(v)]));
  }
  return value;
}

export const MCP_TOOLS_LIST = [
  {
    name: "mikrotik_get_identity",
    description: "Get the identity (system hostname/name) of the MikroTik router.",
    inputSchema: { type: "object", properties: {} },
  },
  {
    name: "mikrotik_get_resources",
    description: "Get MikroTik hardware & software status: CPU load, free memory, total memory, free HDD, architecture, RouterOS version, and uptime.",
    inputSchema: { type: "object", properties: {} },
  },
  {
    name: "mikrotik_get_interfaces",
    description: "List all network interfaces (Ethernet, Bridge, SFP, VLAN) with running status, MAC address, MTU, and RX/TX traffic stats.",
    inputSchema: { type: "object", properties: {} },
  },
  {
    name: "mikrotik_get_ip_addresses",
    description: "List all IP addresses assigned on the router, subnet masks, networks, and assigned interfaces.",
    inputSchema: { type: "object", properties: {} },
  },
  {
    name: "mikrotik_get_routes",
    description: "List the IP routing table, default gateways, routing distances (for Multi-WAN failover), and gateway check status.",
    inputSchema: { type: "object", properties: {} },
  },
  {
    name: "mikrotik_get_dhcp_leases",
    description: "List all active DHCP server leases, connected client hostnames, MAC addresses, assigned IP, and lease status.",
    inputSchema: { type: "object", properties: {} },
  },
  {
    name: "mikrotik_get_firewall",
    description: "Retrieve MikroTik firewall rules from a specific table (filter, nat, mangle, raw, or address-list).",
    inputSchema: {
      type: "object",
      properties: {
        table: {
          type: "string",
          description: "Firewall table to query: filter (default), nat, mangle, raw, address-list",
          enum: ["filter", "nat", "mangle", "raw", "address-list"]
        }
      }
    },
  },
  {
    name: "mikrotik_get_dns",
    description: "Get MikroTik DNS server settings, cache status, and static DNS entries (including DNS sinkhole/blocking rules).",
    inputSchema: { type: "object", properties: {} },
  },
  {
    name: "mikrotik_ping",
    description: "Execute a ping from the MikroTik router to a destination host or IP to test network reachability and latency.",
    inputSchema: {
      type: "object",
      properties: {
        address: { type: "string", description: "Target IP or hostname to ping (e.g. 8.8.8.8 or google.com)" },
        count: { type: "number", description: "Number of ping packets to send, 1-20 (default: 4)" }
      },
      required: ["address"]
    },
  },
  {
    name: "mikrotik_get_logs",
    description: "Get recent system log entries from the MikroTik router for auditing and diagnostics.",
    inputSchema: {
      type: "object",
      properties: {
        lines: { type: "number", description: "Optional limit of log lines to retrieve (default: 50)" }
      }
    },
  },
  {
    name: "mikrotik_run_command",
    description: "Run a RouterOS API menu path. Read-only by default: only menus ending in /print are allowed unless MCP_ALLOW_WRITE=true.",
    inputSchema: {
      type: "object",
      properties: {
        menu: { type: "string", description: "The API menu to run (e.g. /ip/address/print or /ip/route/print)" },
        params: { type: "object", description: "Optional query parameters or arguments (e.g. { numbers: '*1', comment: 'test' })", additionalProperties: { type: "string" } }
      },
      required: ["menu"],
    },
  },
  {
    name: "scan_ports",
    description: "TCP connect scan of one host (IPv4 or hostname) from the machine running this server. Scope limited to MCP_SCAN_ALLOW CIDRs (default: loopback + private ranges).",
    inputSchema: {
      type: "object",
      properties: {
        host: { type: "string", description: "IPv4 address or hostname to scan" },
        ports: { type: "string", description: 'Ports to probe, e.g. "22,80,443" or "1-1024". Default: common TCP ports' },
        timeout: { type: "number", description: "Per-port timeout in ms (100-5000, default 600)" },
      },
      required: ["host"],
    },
  },
  {
    name: "scan_subnet",
    description: "Discover hosts with open ports on an IPv4 subnet (/24 max, private ranges by default). Returns host -> open ports.",
    inputSchema: {
      type: "object",
      properties: {
        cidr: { type: "string", description: 'Subnet to scan, e.g. "192.168.88.0/24"' },
        ports: { type: "string", description: "Ports to probe (same syntax as scan_ports)" },
        timeout: { type: "number", description: "Per-port timeout in ms (100-5000, default 600)" },
      },
      required: ["cidr"],
    },
  },
];

export class McpMikrotikServer {
  private api: RouterOSAPI;

  constructor() {
    this.api = this.createRouterApi();

    process.on("SIGINT", async () => {
      this.closeApi();
      process.exit(0);
    });

    process.on("uncaughtException", (err: any) => {
      log(`${color.red("[UNCAUGHT]")} Exception: ${err?.message || err}`, "error");
    });
    process.on("unhandledRejection", (reason) => {
      log(`${color.red("[UNHANDLED]")} Rejection: ${reason}`, "error");
    });
  }

  private createRouterApi(): RouterOSAPI {
    const api = new RouterOSAPI({
      host: MIKROTIK_HOST,
      user: MIKROTIK_USER,
      password: MIKROTIK_PASSWORD,
      port: MIKROTIK_PORT,
      timeout: 30,
      keepalive: true,
    });

    api.on("error", (error: any) => {
      log(`${color.yellow("[ROUTEROS]")} Socket event: ${error?.message || error}`, "warning");
    });

    return api;
  }

  private closeApi() {
    try {
      if (this.api && this.api.connected) {
        this.api.close();
      }
    } catch (e) {}
  }

  public async connectApi() {
    if (!this.api || !this.api.connected) {
      try {
        await this.api.connect();
        log(`${color.green("[ROUTEROS]")} Connected to MikroTik Router at ${MIKROTIK_HOST}:${MIKROTIK_PORT}`, "success");
      } catch (err: any) {
        log(`${color.yellow("[ROUTEROS]")} Re-establishing connection: ${err?.message || err}`, "warning");
        this.closeApi();
        this.api = this.createRouterApi();
        await this.api.connect();
        log(`${color.green("[ROUTEROS]")} Reconnected to MikroTik Router at ${MIKROTIK_HOST}:${MIKROTIK_PORT}`, "success");
      }
    }
  }

  private async executeMikrotik<T>(fn: () => Promise<T>): Promise<T> {
    await this.connectApi();
    try {
      return await fn();
    } catch (err: any) {
      // No blind retry: non-idempotent RouterOS commands must not run twice. Drop the socket so the next call reconnects.
      log(`${color.yellow("[ROUTEROS]")} Query failed, resetting connection: ${err?.message || err}`, "warning");
      this.closeApi();
      this.api = this.createRouterApi();
      throw err;
    }
  }

  public async handleToolCall(name: string, args: any): Promise<{ content: Array<{ type: string; text: string }>; isError?: boolean }> {
    const startTime = Date.now();
    const argSummary = args && Object.keys(args).length > 0 ? ` with params: ${JSON.stringify(maskArgs(args))}` : "";
    log(`${color.blue("[TOOL]")} Executing ${color.cyan(name)}${argSummary}`, "info");

    try {
      const result = await this.dispatchToolCall(name, args);
      const elapsed = Date.now() - startTime;
      log(`${color.green("[TOOL]")} Completed ${color.cyan(name)} (${elapsed}ms)`, "success");
      return result;
    } catch (error: any) {
      const elapsed = Date.now() - startTime;
      log(`${color.red("[TOOL]")} Error in ${color.cyan(name)} (${elapsed}ms): ${error.message}`, "error");
      return { content: [{ type: "text", text: `Error executing tool ${name}: ${error.message}` }], isError: true };
    }
  }

  private async dispatchToolCall(name: string, args: any): Promise<{ content: Array<{ type: string; text: string }>; isError?: boolean }> {
    if (name === "mikrotik_get_identity") {
      const response = await this.executeMikrotik(async () => await this.api.write("/system/identity/print"));
      return { content: [{ type: "text", text: JSON.stringify(response, null, 2) }] };
    }
    if (name === "mikrotik_get_resources") {
      const response = await this.executeMikrotik(async () => await this.api.write("/system/resource/print"));
      return { content: [{ type: "text", text: JSON.stringify(response, null, 2) }] };
    }
    if (name === "mikrotik_get_interfaces") {
      const response = await this.executeMikrotik(async () => await this.api.write("/interface/print"));
      return { content: [{ type: "text", text: JSON.stringify(response, null, 2) }] };
    }
    if (name === "mikrotik_get_ip_addresses") {
      const response = await this.executeMikrotik(async () => await this.api.write("/ip/address/print"));
      return { content: [{ type: "text", text: JSON.stringify(response, null, 2) }] };
    }
    if (name === "mikrotik_get_routes") {
      const response = await this.executeMikrotik(async () => await this.api.write("/ip/route/print"));
      return { content: [{ type: "text", text: JSON.stringify(response, null, 2) }] };
    }
    if (name === "mikrotik_get_dhcp_leases") {
      const response = await this.executeMikrotik(async () => await this.api.write("/ip/dhcp-server/lease/print"));
      return { content: [{ type: "text", text: JSON.stringify(response, null, 2) }] };
    }
    if (name === "mikrotik_get_firewall") {
      const { table } = args || {};
      const validTable = ["filter", "nat", "mangle", "raw", "address-list"].includes(table) ? table : "filter";
      const response = await this.executeMikrotik(async () => await this.api.write(`/ip/firewall/${validTable}/print`));
      return { content: [{ type: "text", text: JSON.stringify(response, null, 2) }] };
    }
    if (name === "mikrotik_get_dns") {
      const settings = await this.executeMikrotik(async () => await this.api.write("/ip/dns/print"));
      const statics = await this.executeMikrotik(async () => await this.api.write("/ip/dns/static/print"));
      return { content: [{ type: "text", text: JSON.stringify({ settings, statics }, null, 2) }] };
    }
    if (name === "mikrotik_ping") {
      const { address, count } = args || {};
      if (typeof address !== "string" || !address.trim()) throw new Error("mikrotik_ping requires address");
      const pingCount = String(Math.min(20, Math.max(1, Math.trunc(Number(count ?? 4)) || 4)));
      const response = await this.executeMikrotik(async () => {
        return await (this.api as any).write("/ping", [`=address=${address}`, `=count=${pingCount}`]);
      });
      return { content: [{ type: "text", text: JSON.stringify(response, null, 2) }] };
    }
    if (name === "mikrotik_get_logs") {
      const { lines } = args || {};
      const response = await this.executeMikrotik(async () => await this.api.write("/log/print"));
      const result = (lines && Number(lines) > 0) ? response.slice(-Number(lines)) : response.slice(-50);
      return { content: [{ type: "text", text: JSON.stringify(result, null, 2) }] };
    }
    if (name === "mikrotik_run_command") {
      const { menu, params } = args || {};
      if (typeof menu !== "string" || !/^\/[A-Za-z0-9_\-/]+$/.test(menu)) {
        throw new Error("menu must be a RouterOS API path like /ip/address/print");
      }
      if (!ALLOW_WRITE && !/\/print(\/|$)/.test(menu)) {
        throw new Error("read-only mode: only .../print menus are allowed. Set MCP_ALLOW_WRITE=true to enable writes.");
      }
      const response = await this.executeMikrotik(async () => {
        if (params) {
          if (Array.isArray(params)) {
            return await (this.api as any).write(menu, params);
          }
          if (typeof params === "object" && Object.keys(params).length > 0) {
            const paramList = Object.entries(params).map(([k, v]) => `=${k}=${v}`);
            return await (this.api as any).write(menu, paramList);
          }
        }
        return await this.api.write(menu);
      });
      return { content: [{ type: "text", text: JSON.stringify(response, null, 2) }] };
    }
    if (name === "scan_ports") {
      const { host, ports, timeout } = args || {};
      if (!host || typeof host !== "string") throw new Error("scan_ports requires host");
      const ip = await resolveInScope(host);
      const open = await scanHost(ip, parsePorts(ports), clampTimeout(timeout));
      return { content: [{ type: "text", text: JSON.stringify({ host, ip, open_ports: open }, null, 2) }] };
    }
    if (name === "scan_subnet") {
      const { cidr, ports, timeout } = args || {};
      const hosts = expandCidr(String(cidr || ""));
      const denied = hosts.find(h => !inScope(h));
      if (denied) throw new Error(`Subnet range is outside scan scope (e.g. ${denied}). Adjust MCP_SCAN_ALLOW.`);
      const portList = parsePorts(ports);
      if (hosts.length * portList.length > 65536) {
        throw new Error(`Too many probes (${hosts.length} hosts x ${portList.length} ports). Narrow the subnet or port list (max 65536 probes per call).`);
      }
      const timeoutMs = clampTimeout(timeout);
      const gate = createGate();
      const found: Record<string, number[]> = {};
      await Promise.all(hosts.map(async h => {
        const open = await scanHost(h, portList, timeoutMs, gate);
        if (open.length > 0) found[h] = open;
      }));
      return { content: [{ type: "text", text: JSON.stringify({ cidr, probed_hosts: hosts.length, probed_ports: portList.length, hosts: found }, null, 2) }] };
    }

    throw new McpError(ErrorCode.MethodNotFound, `Unknown tool: ${name}`);
  }

  public createMcpServer(): Server {
    const server = new Server(
      {
        name: "mcp-mikrotik",
        version: "1.0.0",
      },
      {
        capabilities: {
          tools: {},
          prompts: {},
        },
      }
    );

    this.setupToolHandlers(server);
    server.onerror = (error) => log(`${color.red("[MCP]")} Error: ${error?.message || error}`, "error");
    return server;
  }

  private setupToolHandlers(server: Server) {
    server.setRequestHandler(ListPromptsRequestSchema, async () => ({
      prompts: [
        {
          name: "mikrotik_diagnostics",
          description: "Perform a comprehensive health and status audit on MikroTik router (CPU, interfaces, failover, firewall).",
        },
        {
          name: "mikrotik_topology",
          description: "Map out network topology: IP assignments, active interfaces, routing table, and DHCP leases.",
        },
      ],
    }));

    server.setRequestHandler(GetPromptRequestSchema, async (request) => {
      if (request.params.name === "mikrotik_diagnostics") {
        return {
          description: "Prompt to inspect MikroTik router health",
          messages: [
            {
              role: "user",
              content: {
                type: "text",
                text: "Please perform a complete diagnostic on the MikroTik router (system resources, CPU load, WAN & interface states, IP routes & failover, firewall status) and summarize findings.",
              },
            },
          ],
        };
      }
      if (request.params.name === "mikrotik_topology") {
        return {
          description: "Prompt to map network topology",
          messages: [
            {
              role: "user",
              content: {
                type: "text",
                text: "Please map out the network topology by retrieving all assigned IP addresses (/ip/address), active interfaces (/interface), routing table (/ip/route), and active DHCP client leases (/ip/dhcp-server/lease).",
              },
            },
          ],
        };
      }
      throw new McpError(ErrorCode.MethodNotFound, `Unknown prompt: ${request.params.name}`);
    });

    server.setRequestHandler(ListToolsRequestSchema, async () => ({
      tools: MCP_TOOLS_LIST,
    }));

    server.setRequestHandler(CallToolRequestSchema, async (request) => {
      return await this.handleToolCall(request.params.name, request.params.arguments);
    });
  }

  async runStdio() {
    const server = this.createMcpServer();
    const transport = new StdioServerTransport();
    await server.connect(transport);
    log(`${color.green("[GATEWAY]")} Running in Stdio mode (MikroTik target: ${MIKROTIK_HOST}:${MIKROTIK_PORT})`, "info");
  }

  async run() {
    const app = express();
    app.use(cors({ origin: CORS_ORIGINS.length ? CORS_ORIGINS : false }));

    const sessions = new Map<string, { transport: SSEServerTransport; server: Server }>();

    // Authentication middleware: Bearer token in header only (never query string, never a client secret).
    const requireAuth = (req: express.Request, res: express.Response, next: express.NextFunction) => {
      const authHeader = req.headers.authorization;
      const bearerToken = authHeader?.toLowerCase().startsWith("bearer ")
        ? authHeader.slice(7).trim()
        : null;

      if (bearerToken && sameSecret(bearerToken, MCP_TOKEN)) {
        return next();
      }

      log(`${color.yellow("[SECURITY]")} Unauthorized access attempt from ${req.ip} to ${req.method} ${req.path}`, "warning");
      res.setHeader("WWW-Authenticate", 'Bearer realm="mcp-mikrotik"');
      return res.status(401).json({ error: "Unauthorized" });
    };

    // Health check endpoint: liveness only, no router details.
    app.get("/health", (req, res) => {
      res.json({ status: "ok", version: "1.0.0", uptime_seconds: process.uptime() });
    });

    // Direct API call endpoint
    app.post("/api/call", express.json(), requireAuth, async (req, res) => {
      const { name, tool, arguments: args } = req.body || {};
      const targetTool = name || tool;
      if (!targetTool) {
        return res.status(400).json({ error: "Missing parameter: name or tool" });
      }
      try {
        const result = await this.handleToolCall(targetTool, args || {});
        res.json(result);
      } catch (err: any) {
        res.status(500).json({ error: err.message, isError: true });
      }
    });

    // List tools endpoint
    app.get("/api/tools", requireAuth, (req, res) => {
      res.json({ tools: MCP_TOOLS_LIST });
    });

    // OAuth 2.0 endpoints: only active when MCP_CLIENT_ID + MCP_CLIENT_SECRET are configured.
    const authCodes = new Map<string, { clientId: string; redirectUri: string; expires: number }>();
    const refreshTokens = new Map<string, { clientId: string }>();

    const clientAuthed = (req: express.Request): boolean => {
      let id = "", secret = "";
      const h = req.headers.authorization;
      if (h?.toLowerCase().startsWith("basic ")) {
        const [a, b] = Buffer.from(h.slice(6).trim(), "base64").toString().split(":");
        id = a ?? "";
        secret = b ?? "";
      }
      if (!id) {
        id = typeof req.body?.client_id === "string" ? req.body.client_id : "";
        secret = typeof req.body?.client_secret === "string" ? req.body.client_secret : "";
      }
      return sameSecret(id, OAUTH_CLIENT_ID) && sameSecret(secret, OAUTH_CLIENT_SECRET);
    };

    if (OAUTH_ENABLED) {
      const baseUrlFor = (req: express.Request) => `${req.headers["x-forwarded-proto"] || req.protocol}://${req.get("host")}`;

      const protectedResourceResponse = (req: express.Request, res: express.Response) => {
        res.json({
          resource: `${baseUrlFor(req)}${req.path.replace("/.well-known/oauth-protected-resource", "")}`,
          authorization_servers: [ baseUrlFor(req) ],
        });
      };
      app.get("/.well-known/oauth-protected-resource/sse", protectedResourceResponse);
      app.get("/.well-known/oauth-protected-resource", protectedResourceResponse);

      const authServerMetadata = (req: express.Request, res: express.Response) => {
        const baseUrl = baseUrlFor(req);
        res.json({
          issuer: baseUrl,
          authorization_endpoint: `${baseUrl}/authorize`,
          token_endpoint: `${baseUrl}/token`,
          token_endpoint_auth_methods_supported: ["client_secret_basic", "client_secret_post"],
          grant_types_supported: ["authorization_code", "client_credentials", "refresh_token"],
          response_types_supported: ["code"],
          scopes_supported: ["mcp"],
        });
      };
      app.get("/.well-known/oauth-authorization-server", authServerMetadata);
      app.get("/.well-known/openid-configuration", authServerMetadata);

      app.get("/authorize", (req, res) => {
        const redirectUri = typeof req.query.redirect_uri === "string" ? req.query.redirect_uri : "";
        const clientId = typeof req.query.client_id === "string" ? req.query.client_id : "";
        if (!REDIRECT_URIS.includes(redirectUri)) {
          return res.status(400).json({ error: "invalid_request", error_description: "redirect_uri not in MCP_REDIRECT_URIS allowlist" });
        }
        if (!sameSecret(clientId, OAUTH_CLIENT_ID)) {
          return res.status(400).json({ error: "invalid_request", error_description: "unknown client_id" });
        }
        const code = crypto.randomBytes(24).toString("base64url");
        authCodes.set(code, { clientId, redirectUri, expires: Date.now() + 5 * 60_000 });
        const url = new URL(redirectUri);
        url.searchParams.set("code", code);
        if (typeof req.query.state === "string") url.searchParams.set("state", req.query.state);
        res.redirect(url.toString());
      });

      const issueToken = (res: express.Response) => {
        const refresh = crypto.randomBytes(32).toString("base64url");
        refreshTokens.set(refresh, { clientId: OAUTH_CLIENT_ID });
        res.json({ access_token: MCP_TOKEN, token_type: "Bearer", expires_in: 3600, refresh_token: refresh });
      };

      app.post("/token", express.urlencoded({ extended: true }), express.json(), (req, res) => {
        if (!clientAuthed(req)) return res.status(401).json({ error: "invalid_client" });
        const grant = req.body?.grant_type;
        if (grant === "client_credentials") return issueToken(res);
        if (grant === "authorization_code") {
          const code = typeof req.body?.code === "string" ? req.body.code : "";
          const rec = authCodes.get(code);
          if (!rec || rec.expires < Date.now() || rec.clientId !== OAUTH_CLIENT_ID) {
            authCodes.delete(code);
            return res.status(400).json({ error: "invalid_grant" });
          }
          if (typeof req.body?.redirect_uri === "string" && req.body.redirect_uri !== rec.redirectUri) {
            return res.status(400).json({ error: "invalid_grant", error_description: "redirect_uri mismatch" });
          }
          authCodes.delete(code);
          return issueToken(res);
        }
        if (grant === "refresh_token") {
          const rt = typeof req.body?.refresh_token === "string" ? req.body.refresh_token : "";
          if (!refreshTokens.has(rt)) return res.status(400).json({ error: "invalid_grant" });
          refreshTokens.delete(rt);
          return issueToken(res);
        }
        return res.status(400).json({ error: "unsupported_grant_type" });
      });

      setInterval(() => {
        const now = Date.now();
        for (const [c, rec] of authCodes) if (rec.expires < now) authCodes.delete(c);
      }, 60_000).unref();
    }

    // Streamable HTTP Transport
    const handleStreamableHttp = async (req: express.Request, res: express.Response) => {
      const clientVersion = req.headers["mcp-protocol-version"];
      if (typeof clientVersion === "string" && !SUPPORTED_PROTOCOL_VERSIONS.includes(clientVersion)) {
        req.headers["mcp-protocol-version"] = LATEST_PROTOCOL_VERSION;
        for (let i = 0; i < req.rawHeaders.length; i += 2) {
          if (req.rawHeaders[i].toLowerCase() === "mcp-protocol-version") {
            req.rawHeaders[i + 1] = LATEST_PROTOCOL_VERSION;
          }
        }
      }

      const server = this.createMcpServer();
      const transport = new StreamableHTTPServerTransport({
        sessionIdGenerator: undefined,
        enableJsonResponse: true,
      });
      res.on("close", () => {
        transport.close().catch(() => {});
        server.close().catch(() => {});
      });
      try {
        await server.connect(transport);
        await transport.handleRequest(req, res, req.body);
      } catch (err: any) {
        log(`${color.red("[STREAMABLE HTTP]")} Error: ${err?.message || err}`, "error");
        if (!res.headersSent) {
          res.status(500).json({
            jsonrpc: "2.0",
            error: { code: -32603, message: "Internal server error" },
            id: null,
          });
        }
      }
    };

    app.post("/mcp", express.json(), requireAuth, handleStreamableHttp);
    app.get("/mcp", (_req, res) => res.status(405).json({ jsonrpc: "2.0", error: { code: -32000, message: "Method not allowed." }, id: null }));
    app.delete("/mcp", (_req, res) => res.status(405).json({ jsonrpc: "2.0", error: { code: -32000, message: "Method not allowed." }, id: null }));

    // SSE Transport
    app.get("/sse", requireAuth, async (req, res) => {
      const server = this.createMcpServer();
      const transport = new SSEServerTransport("/message", res);

      await server.connect(transport);
      sessions.set(transport.sessionId, { transport, server });
      log(`${color.green("[SSE]")} Client connected securely! Session: ${transport.sessionId}`, "success");

      res.on("close", async () => {
        log(`${color.blue("[SSE]")} Connection closed for session: ${transport.sessionId}`, "info");
        sessions.delete(transport.sessionId);
        try {
          await server.close();
        } catch (e) {}
      });
    });

    app.post("/message", express.json(), requireAuth, async (req, res) => {
      const sessionId = (req.query.sessionId as string | undefined) || (req.headers["x-session-id"] as string | undefined);
      const session = sessionId ? sessions.get(sessionId) : undefined;
      if (!session) return res.status(404).json({ error: "No active SSE session" });

      try {
        await session.transport.handlePostMessage(req, res, req.body);
      } catch (err: any) {
        if (!res.headersSent) {
          res.status(500).send(err?.message || "Internal server error");
        }
      }
    });

    app.listen(PORT, (err?: Error) => {
      if (err) {
        const code = (err as NodeJS.ErrnoException).code;
        if (code === "EADDRINUSE") {
          log(`${color.red("[FATAL]")} Port ${PORT} is already in use by another process.`, "error");
        } else {
          log(`${color.red("[FATAL]")} Failed to listen on port ${PORT}: ${err.message}`, "error");
        }
        process.exit(1);
      }
      log(`${color.green("[GATEWAY]")} MCP MikroTik Server v1.0.0 running on port ${PORT}`, "success");
      log(`${color.green("[MIKROTIK]")} Router API target: ${MIKROTIK_HOST}:${MIKROTIK_PORT}`, "info");
      log(`${color.green("[SECURITY]")} Bearer auth required; OAuth ${OAUTH_ENABLED ? "enabled" : "disabled"}; writes ${ALLOW_WRITE ? "enabled" : "read-only"}`, "info");
    });
  }
}

const server = new McpMikrotikServer();
if (process.argv.includes("--stdio")) {
  server.runStdio().catch(console.error);
} else {
  if (!MCP_TOKEN) {
    console.error("MCP_TOKEN is required for HTTP mode. Set it in .env or the environment.");
    process.exit(1);
  }
  server.run().catch(console.error);
}
