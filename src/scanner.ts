import net from "node:net";
import dns from "node:dns/promises";

// ponytail: IPv4 + TCP connect only; full 1-65535 allowed for a single host, subnet calls capped by probe budget below.
// MCP_SCAN_ALLOW: "*" (default) = any IPv4; or a comma-separated CIDR allowlist to restrict.
const DEFAULT_ALLOW = "*";
const DEFAULT_PORTS = "22,80,443,445,3389,8291,8728,8729,2022";
const MAX_HOSTS = 256;
const MAX_PORTS = 65535;
const SUBNET_PROBE_BUDGET = 65536;
const CONCURRENCY = 256;

function v4(ip: string): number | null {
  if (!net.isIPv4(ip)) return null;
  const p = ip.split(".").map(Number);
  return ((p[0] << 24) | (p[1] << 16) | (p[2] << 8) | p[3]) >>> 0;
}

function allowRanges(): Array<[number, number]> {
  const raw = (process.env.MCP_SCAN_ALLOW || DEFAULT_ALLOW).split(",").map(s => s.trim()).filter(Boolean);
  if (raw.includes("*")) return [[0, 0xFFFFFFFF]];
  return raw.map(entry => {
    const [ip, bitsRaw] = entry.split("/");
    const base = v4(ip ?? "");
    if (base === null) throw new Error(`Invalid MCP_SCAN_ALLOW entry: ${entry}`);
    const bits = bitsRaw === undefined ? 32 : Number(bitsRaw);
    if (!Number.isInteger(bits) || bits < 0 || bits > 32) throw new Error(`Invalid MCP_SCAN_ALLOW entry: ${entry}`);
    const size = 2 ** (32 - bits);
    const start = Math.floor(base / size) * size;
    return [start, start + size - 1] as [number, number];
  });
}

export function inScope(ip: string): boolean {
  const n = v4(ip);
  if (n === null) return false;
  return allowRanges().some(([a, b]) => n >= a && n <= b);
}

export async function resolveInScope(host: string): Promise<string> {
  let ip = host;
  if (v4(host) === null) {
    const looked = await dns.lookup(host, { family: 4 }).catch(() => null);
    if (!looked) throw new Error(`Cannot resolve host: ${host}`);
    ip = looked.address;
  }
  if (!inScope(ip)) throw new Error(`Host ${host} (${ip}) is outside scan scope. Add it to MCP_SCAN_ALLOW to permit.`);
  return ip;
}

export function parsePorts(spec: unknown): number[] {
  if (spec === undefined || spec === null || String(spec).trim() === "") spec = DEFAULT_PORTS;
  const out = new Set<number>();
  for (const part of String(spec).split(",")) {
    const t = part.trim();
    if (!t) continue;
    const m = /^(\d+)(?:-(\d+))?$/.exec(t);
    if (!m) throw new Error(`Invalid port spec: ${t}`);
    const a = Number(m[1]);
    const b = m[2] ? Number(m[2]) : a;
    if (a < 1 || b > 65535 || a > b) throw new Error(`Port out of range: ${t}`);
    for (let p = a; p <= b; p++) {
      out.add(p);
      if (out.size > MAX_PORTS) throw new Error(`Too many ports (max ${MAX_PORTS})`);
    }
  }
  return [...out].sort((x, y) => x - y);
}

export function clampTimeout(v: unknown): number {
  const n = Number(v);
  return Number.isFinite(n) && n > 0 ? Math.min(5000, Math.max(100, Math.floor(n))) : 600;
}

export function createGate(limit = CONCURRENCY): () => Promise<() => void> {
  let active = 0;
  const queue: Array<() => void> = [];
  return async () => {
    if (active >= limit) await new Promise<void>(r => queue.push(r));
    else active++;
    let released = false;
    return () => {
      if (released) return;
      released = true;
      const next = queue.shift();
      if (next) next();
      else active--;
    };
  };
}

function probe(ip: string, port: number, timeoutMs: number, gate: () => Promise<() => void>): Promise<boolean> {
  return gate().then(release => new Promise<boolean>(resolve => {
    const sock = net.connect({ host: ip, port });
    let done = false;
    const finish = (ok: boolean) => {
      if (done) return;
      done = true;
      sock.destroy();
      release();
      resolve(ok);
    };
    sock.setTimeout(timeoutMs, () => finish(false));
    sock.once("connect", () => finish(true));
    sock.once("error", () => finish(false));
  }));
}

export async function scanHost(ip: string, ports: number[], timeoutMs: number, gate = createGate()): Promise<number[]> {
  const results = await Promise.all(ports.map(p => probe(ip, p, timeoutMs, gate).then(ok => (ok ? p : 0))));
  return results.filter(p => p > 0);
}

export function expandCidr(cidr: string): string[] {
  const [ip, bitsRaw] = cidr.split("/");
  const base = v4(ip ?? "");
  if (base === null) throw new Error(`Invalid CIDR: ${cidr}`);
  const bits = bitsRaw === undefined ? 32 : Number(bitsRaw);
  if (!Number.isInteger(bits) || bits < 0 || bits > 32) throw new Error(`Invalid CIDR: ${cidr}`);
  const size = 2 ** (32 - bits);
  if (size > MAX_HOSTS) throw new Error(`Subnet too large (max ${MAX_HOSTS} addresses)`);
  const start = Math.floor(base / size) * size;
  const hosts: string[] = [];
  for (let n = start; n < start + size; n++) hosts.push([n >>> 24, (n >>> 16) & 255, (n >>> 8) & 255, n & 255].join("."));
  if (bits < 31) {
    hosts.shift();
    hosts.pop();
  }
  return hosts;
}
