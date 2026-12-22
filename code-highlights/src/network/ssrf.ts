import dns from 'node:dns/promises';
import { isIP } from 'node:net';
import { safeParseUrl } from '../utils/common.js';

export class SsrfBlockedError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'SsrfBlockedError';
  }
}

function parseIpv4(ip: string): [number, number, number, number] | null {
  const parts = ip.split('.');
  if (parts.length !== 4) return null;
  const nums = parts.map((p) => {
    if (!/^\d{1,3}$/.test(p) || (p.length > 1 && p.startsWith('0'))) return -1;
    return Number(p);
  });
  if (nums.some((n) => n < 0 || n > 255)) return null;
  return nums as [number, number, number, number];
}

function isPrivateIpv4Octets([a, b, c]: [number, number, number, number]): boolean {
  return (
    a === 0 || // 0.0.0.0/8
    a === 10 || // 10.0.0.0/8
    (a === 100 && b >= 64 && b <= 127) || // 100.64.0.0/10 (CGNAT)
    a === 127 || // 127.0.0.0/8 (loopback)
    (a === 169 && b === 254) || // 169.254.0.0/16 (link-local / IMDS)
    (a === 172 && b >= 16 && b <= 31) || // 172.16.0.0/12
    (a === 192 && b === 0 && c === 0) || // 192.0.0.0/24 (IETF protocol assignments)
    (a === 192 && b === 0 && c === 2) || // 192.0.2.0/24 (TEST-NET-1)
    (a === 192 && b === 88 && c === 99) || // 192.88.99.0/24 (6to4 relay anycast)
    (a === 192 && b === 168) || // 192.168.0.0/16
    (a === 198 && (b === 18 || b === 19)) || // 198.18.0.0/15 (benchmarking)
    (a === 198 && b === 51 && c === 100) || // 198.51.100.0/24 (TEST-NET-2)
    (a === 203 && b === 0 && c === 113) || // 203.0.113.0/24 (TEST-NET-3)
    a >= 224 // 224.0.0.0/4 (multicast) & 240.0.0.0/4 (reserved)
  );
}

function parseIpv6Groups(ip: string): number[] | null {
  const lastColon = ip.lastIndexOf(':');
  let addr = ip;
  if (lastColon !== -1 && ip.slice(lastColon + 1).includes('.')) {
    const octets = parseIpv4(ip.slice(lastColon + 1));
    if (!octets) return null;
    const hi = ((octets[0] << 8) | octets[1]).toString(16);
    const lo = ((octets[2] << 8) | octets[3]).toString(16);
    addr = `${ip.slice(0, lastColon)}:${hi}:${lo}`;
  }
  const halves = addr.split('::');
  if (halves.length > 2) return null;
  const left = halves[0] ? halves[0].split(':') : [];
  const right = halves.length === 2 && halves[1] ? halves[1].split(':') : [];
  const missing = 8 - left.length - right.length;
  if (halves.length === 1 ? missing !== 0 : missing < 0) return null;
  const parts = [...left, ...Array<string>(missing).fill('0'), ...right];
  const groups = parts.map((p) => (/^[0-9a-f]{1,4}$/i.test(p) ? parseInt(p, 16) : -1));
  return groups.every((g) => g >= 0 && g <= 0xffff) ? groups : null;
}

/** True when an IPv4 or IPv6 address belongs to a private, loopback, link-local, or reserved range. */
export function isPrivateIp(ip: string): boolean {
  const cleaned = ip.trim().replace(/^\[|\]$/g, '').split('%')[0].toLowerCase();
  const v4 = parseIpv4(cleaned);
  if (v4) return isPrivateIpv4Octets(v4);
  // Fail closed on ambiguous/octal dotted-quads (e.g. 012.0.0.1)
  if (/^\d+(?:\.\d+){3}$/.test(cleaned)) return true;

  const g = parseIpv6Groups(cleaned);
  if (!g) return false;

  const isZeroPrefix = g[0] === 0 && g[1] === 0 && g[2] === 0 && g[3] === 0 && g[4] === 0;
  // ::/96 (unspecified, loopback ::1, IPv4-compatible IPv6)
  if (isZeroPrefix && g[5] === 0) return true;
  // ::ffff:0:0/96 (IPv4-mapped IPv6)
  if (isZeroPrefix && g[5] === 0xffff) {
    return isPrivateIpv4Octets([g[6] >> 8, g[6] & 0xff, g[7] >> 8, g[7] & 0xff]);
  }
  // ::ffff:0:0:0/96 (IPv4-translated)
  if (g[0] === 0 && g[1] === 0 && g[2] === 0 && g[3] === 0 && g[4] === 0xffff && g[5] === 0) {
    return true;
  }
  // 64:ff9b::/96 (NAT64 well-known) and 64:ff9b:1::/48 (NAT64 local-use)
  if (
    g[0] === 0x0064 &&
    g[1] === 0xff9b &&
    ((g[2] === 0 && g[3] === 0 && g[4] === 0 && g[5] === 0) || g[2] === 1)
  ) {
    return true;
  }
  // 100::/64 (discard-only), 2001:db8::/32 (documentation), 2002::/16 (6to4)
  if (
    (g[0] === 0x0100 && g[1] === 0 && g[2] === 0 && g[3] === 0) ||
    (g[0] === 0x2001 && g[1] === 0x0db8) ||
    g[0] === 0x2002
  ) {
    return true;
  }
  // fc00::/7 (ULA), fe80::/10 (link-local), fec0::/10 (deprecated site-local), ff00::/8 (multicast)
  return (
    (g[0] & 0xfe00) === 0xfc00 ||
    (g[0] & 0xffc0) === 0xfe80 ||
    (g[0] & 0xffc0) === 0xfec0 ||
    (g[0] & 0xff00) === 0xff00
  );
}

/** Validate URL scheme and block private/internal IP literals and DNS resolutions. */
export async function assertSafePublicUrl(
  urlStr: string,
  opts?: { allowPrivateNet?: boolean; skipDnsLookup?: boolean },
): Promise<void> {
  const parsed = safeParseUrl(urlStr);
  if (!parsed || (parsed.protocol !== 'http:' && parsed.protocol !== 'https:')) {
    throw new SsrfBlockedError(`Blocked non-HTTP(S) URL: ${urlStr}`);
  }
  if (opts?.allowPrivateNet) return;

  const host = parsed.hostname.replace(/^\[|\]$/g, '');
  if (!host) throw new SsrfBlockedError(`Blocked URL with empty host: ${urlStr}`);

  if (isIP(host) !== 0) {
    if (isPrivateIp(host)) {
      throw new SsrfBlockedError(`Blocked private IP target: ${host}`);
    }
    return;
  }

  if (opts?.skipDnsLookup) return;

  let records: Array<{ address: string }>;
  try {
    records = await dns.lookup(host, { all: true });
  } catch {
    throw new SsrfBlockedError(`Blocked unresolvable host: ${host}`);
  }
  if (records.length === 0) {
    throw new SsrfBlockedError(`Blocked host with no DNS records: ${host}`);
  }
  for (const rec of records) {
    if (isPrivateIp(rec.address)) {
      throw new SsrfBlockedError(`Blocked host ${host} resolving to private IP ${rec.address}`);
    }
  }
}
