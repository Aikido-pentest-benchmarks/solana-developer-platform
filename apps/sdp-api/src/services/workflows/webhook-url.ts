// Outbound webhook URL safety (SSRF).
//
// `send_webhook` makes the workflow engine fetch an issuer-supplied URL from inside the
// cluster, and the HTTP status lands in the execution log — which turns a naive fetch
// into a readable internal port scanner and a path to the cloud metadata endpoint.
//
// Two layers:
//   * `checkWebhookUrlSyntax` — synchronous, no DNS. Used by the save-time zod schema so
//     an issuer gets immediate feedback and obviously-bad URLs never reach storage.
//   * `resolveWebhookUrl` — adds DNS resolution, run immediately before each fetch. This
//     is the actual security boundary: the save-time check can't see where a hostname
//     points, and the answer can change between save and send.
//
// A DNS-rebinding attacker can still flip a public hostname to a private address in the
// window between our lookup and the runtime's own connect. Closing that needs a
// pinned-IP connect (custom agent/socket), which is out of scope here; the metadata
// endpoint and every literal private address are blocked either way.

import { lookup } from "node:dns/promises";

export type WebhookUrlRejection =
  | "INVALID_URL"
  | "INSECURE_SCHEME"
  | "PRIVATE_HOST"
  | "UNRESOLVABLE_HOST";

export type WebhookUrlResult = { ok: true; url: URL } | { ok: false; reason: WebhookUrlRejection };

// Hostnames that never legitimately receive an issuer webhook. `.internal` covers GCP's
// metadata alias (metadata.google.internal); `.local` is mDNS.
const BLOCKED_HOST_SUFFIXES = [".internal", ".local", ".localhost"];
const BLOCKED_HOSTS = new Set(["localhost", "metadata", "metadata.google.internal"]);

function isPrivateIpv4(address: string): boolean {
  const parts = address.split(".");
  if (parts.length !== 4) {
    return false;
  }
  const octets = parts.map((part) => Number(part));
  if (octets.some((octet) => !Number.isInteger(octet) || octet < 0 || octet > 255)) {
    return false;
  }
  const [a, b] = octets as [number, number, number, number];
  return (
    a === 0 || // "this network"
    a === 10 || // RFC1918
    a === 127 || // loopback
    (a === 169 && b === 254) || // link-local, incl. the 169.254.169.254 metadata endpoint
    (a === 172 && b >= 16 && b <= 31) || // RFC1918
    (a === 192 && b === 168) || // RFC1918
    (a === 192 && b === 0) || // IETF protocol assignments
    (a === 198 && (b === 18 || b === 19)) || // benchmarking
    (a === 100 && b >= 64 && b <= 127) || // CGNAT
    a >= 224 // multicast + reserved + broadcast
  );
}

// Expand an IPv6 literal (any valid textual form, incl. `::` compression and an embedded
// dotted quad) into its 16 bytes. Returns null when it isn't a well-formed address.
function parseIpv6Bytes(address: string): number[] | null {
  let value = address.toLowerCase().replace(/^\[|\]$/g, "");
  const zone = value.indexOf("%");
  if (zone !== -1) {
    value = value.slice(0, zone);
  }
  // Trailing dotted quad (::ffff:10.0.0.1) → two hex groups.
  const dotted = value.match(/^(.*:)(\d+)\.(\d+)\.(\d+)\.(\d+)$/);
  if (dotted) {
    const quad = [dotted[2], dotted[3], dotted[4], dotted[5]].map(Number);
    if (quad.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) {
      return null;
    }
    const [q0, q1, q2, q3] = quad as [number, number, number, number];
    value = `${dotted[1]}${((q0 << 8) | q1).toString(16)}:${((q2 << 8) | q3).toString(16)}`;
  }
  const halves = value.split("::");
  if (halves.length > 2) {
    return null;
  }
  const toGroups = (part: string): string[] => (part === "" ? [] : part.split(":"));
  const head = toGroups(halves[0] ?? "");
  const tail = halves.length === 2 ? toGroups(halves[1] ?? "") : [];
  const missing = 8 - head.length - tail.length;
  if (halves.length === 2 ? missing < 1 : missing !== 0) {
    return null;
  }
  const groups = [...head, ...Array<string>(halves.length === 2 ? missing : 0).fill("0"), ...tail];
  const bytes: number[] = [];
  for (const group of groups) {
    if (!/^[0-9a-f]{1,4}$/.test(group)) {
      return null;
    }
    const n = Number.parseInt(group, 16);
    bytes.push(n >> 8, n & 0xff);
  }
  return bytes.length === 16 ? bytes : null;
}

function isPrivateIpv6(address: string): boolean {
  const bytes = parseIpv6Bytes(address);
  if (!bytes) {
    // Not a parseable address: fail closed.
    return true;
  }
  const v4 = (offset: number, xor = 0) =>
    isPrivateIpv4(
      bytes
        .slice(offset, offset + 4)
        .map((byte) => byte ^ xor)
        .join(".")
    );
  const [b0, b1] = bytes as [number, number];
  const first12Zero = bytes.slice(0, 12).every((byte) => byte === 0);
  const mappedPrefix =
    bytes.slice(0, 10).every((byte) => byte === 0) && bytes[10] === 0xff && bytes[11] === 0xff;

  // Every form that tunnels an IPv4 address is judged by the address it embeds. WHATWG URL
  // serializes `[::ffff:169.254.169.254]` as `[::ffff:a9fe:a9fe]`, so this works on bytes.
  if (first12Zero) {
    return v4(12); // ::/96 (also covers :: and ::1)
  }
  if (mappedPrefix) {
    return v4(12); // ::ffff:0:0/96
  }
  if (b0 === 0x00 && b1 === 0x64 && bytes[2] === 0xff && bytes[3] === 0x9b) {
    // 64:ff9b::/96 NAT64 embeds the v4 address; 64:ff9b:1::/48 is local-use space.
    return bytes.slice(4, 12).every((byte) => byte === 0) ? v4(12) : true;
  }
  if (b0 === 0x20 && b1 === 0x02) {
    return v4(2); // 6to4 2002::/16
  }
  if (b0 === 0x20 && b1 === 0x01 && bytes[2] === 0 && bytes[3] === 0) {
    return v4(12, 0xff); // Teredo 2001::/32: client v4 is stored inverted
  }
  return (
    (b0 & 0xfe) === 0xfc || // unique local fc00::/7
    b0 === 0xfe || // link-local fe80::/10 and deprecated site-local fec0::/10
    b0 === 0xff // multicast
  );
}

export function isPrivateAddress(address: string): boolean {
  return address.includes(":") ? isPrivateIpv6(address) : isPrivateIpv4(address);
}

function isBlockedHostname(hostname: string): boolean {
  const host = hostname.toLowerCase().replace(/\.$/, "");
  if (BLOCKED_HOSTS.has(host) || BLOCKED_HOST_SUFFIXES.some((s) => host.endsWith(s))) {
    return true;
  }
  // A single-label host ("intranet") can only resolve inside the cluster's search domain.
  return !host.includes(".") && !isPrivateAddress(host);
}

// Save-time check: scheme + literal-address + hostname denylist. No DNS.
export function checkWebhookUrlSyntax(raw: string): WebhookUrlResult {
  let url: URL;
  try {
    url = new URL(raw);
  } catch {
    return { ok: false, reason: "INVALID_URL" };
  }
  // https only: the delivery carries holder wallets and counterparty ids, and the HMAC
  // signature is worthless if the body itself is readable in transit.
  if (url.protocol !== "https:") {
    return { ok: false, reason: "INSECURE_SCHEME" };
  }
  const hostname = url.hostname.replace(/^\[|\]$/g, "");
  if (isPrivateAddress(hostname) || isBlockedHostname(hostname)) {
    return { ok: false, reason: "PRIVATE_HOST" };
  }
  return { ok: true, url };
}

// Runtime check: everything above, plus every address the hostname resolves to.
export async function resolveWebhookUrl(raw: string): Promise<WebhookUrlResult> {
  const syntax = checkWebhookUrlSyntax(raw);
  if (!syntax.ok) {
    return syntax;
  }
  const hostname = syntax.url.hostname.replace(/^\[|\]$/g, "");
  if (isPrivateAddress(hostname)) {
    return { ok: false, reason: "PRIVATE_HOST" };
  }
  let resolved: Array<{ address: string }>;
  try {
    resolved = await lookup(hostname, { all: true });
  } catch {
    return { ok: false, reason: "UNRESOLVABLE_HOST" };
  }
  if (resolved.length === 0 || resolved.some((entry) => isPrivateAddress(entry.address))) {
    return { ok: false, reason: resolved.length === 0 ? "UNRESOLVABLE_HOST" : "PRIVATE_HOST" };
  }
  return { ok: true, url: syntax.url };
}
