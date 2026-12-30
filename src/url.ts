export interface Target {
  url: URL;
  /** Hostname without IPv6 brackets, ASCII (punycode for IDNs), ready for a socket. */
  host: string;
  port: number;
  isIP: boolean;
}

export function target(input: string | URL, scheme: string, defaultPort: number): Target {
  const url = new URL(String(input));
  if (url.protocol !== scheme + ":") throw new TypeError(`expected a ${scheme}:// URL, got ${url.protocol}`);
  if (!url.hostname) throw new TypeError(`no host in ${url}`);
  const raw = url.hostname.replace(/^\[|\]$/g, "");
  const isIP = /^[\d.]+$/.test(raw) || raw.includes(":");
  const host = isIP ? raw : hostToASCII(raw);
  // requests carry the punycode form of an IDN (Gemini spec), not WHATWG's percent-encoding
  if (!isIP && host !== raw) url.hostname = host;
  return { url, host, port: url.port ? Number(url.port) : defaultPort, isIP };
}

/** Default port of each scheme this library speaks. */
export const DEFAULT_PORTS: Readonly<Record<string, number>> = {
  gemini: 1965, titan: 1965, spartan: 300, nex: 1900, gopher: 70, gophers: 70, scroll: 5699,
  misfin: 1958, text: 1961, finger: 79, guppy: 6775,
};

/**
 * WHATWG URL keeps non-ASCII hosts of non-special schemes (gemini://, gopher://, …) percent-encoded.
 * This turns them into lowercase ASCII, with punycode (RFC 3492) labels for IDNs.
 */
export function hostToASCII(host: string): string {
  let h = host;
  if (h.includes("%")) {
    try {
      h = decodeURIComponent(h);
    } catch {
      /* keep as is */
    }
  }
  return h
    .normalize("NFC")
    .toLowerCase()
    .split(".")
    .map((l) => (/^[\x00-\x7f]*$/.test(l) ? l : "xn--" + punycode(l)))
    .join(".");
}

/** RFC 3492 punycode encoder for one label. */
function punycode(input: string): string {
  const cps = Array.from(input, (c) => c.codePointAt(0)!);
  const base = 36, tMin = 1, tMax = 26, skew = 38, damp = 700;
  const digit = (d: number) => String.fromCharCode(d + 22 + 75 * (d < 26 ? 1 : 0));
  const adapt = (delta: number, num: number, first: boolean) => {
    delta = first ? Math.floor(delta / damp) : delta >> 1;
    delta += Math.floor(delta / num);
    let k = 0;
    while (delta > ((base - tMin) * tMax) >> 1) {
      delta = Math.floor(delta / (base - tMin));
      k += base;
    }
    return k + Math.floor(((base - tMin + 1) * delta) / (delta + skew));
  };
  let out = cps.filter((c) => c < 0x80).map((c) => String.fromCharCode(c)).join("");
  const b = out.length;
  let h = b;
  if (b > 0) out += "-";
  let n = 0x80, delta = 0, bias = 72;
  while (h < cps.length) {
    const m = Math.min(...cps.filter((c) => c >= n));
    delta += (m - n) * (h + 1);
    n = m;
    for (const c of cps) {
      if (c < n) delta++;
      if (c === n) {
        let q = delta;
        for (let k = base; ; k += base) {
          const t = k <= bias ? tMin : k >= bias + tMax ? tMax : k - bias;
          if (q < t) break;
          out += digit(t + ((q - t) % (base - t)));
          q = Math.floor((q - t) / (base - t));
        }
        out += digit(q);
        bias = adapt(delta, h + 1, h === b);
        delta = 0;
        h++;
      }
    }
    delta++;
    n++;
  }
  return out;
}

const UNRESERVED = /[A-Za-z0-9\-._~]/;

/**
 * Canonical form of a smolnet URL, for de-duplication and cache keys: lowercase scheme and host,
 * punycode IDNs, default port dropped, "." / ".." resolved, empty path as "/", fragment removed,
 * percent-escapes uppercased and unreserved characters decoded. Gopher selectors are left byte-exact.
 */
export function normalizeUrl(input: string | URL): string {
  const u = new URL(String(input));
  const scheme = u.protocol.slice(0, -1).toLowerCase();
  if (!u.host) return u.href.replace(/#.*$/, "");
  const raw = u.hostname;
  const ip6 = raw.startsWith("[");
  const host = ip6 ? raw.toLowerCase() : /^[\d.]+$/.test(raw) ? raw : hostToASCII(raw);
  const port = u.port && Number(u.port) !== DEFAULT_PORTS[scheme] ? ":" + u.port : "";
  const auth = u.username ? u.username + (u.password ? ":" + u.password : "") + "@" : "";
  const gopher = scheme === "gopher" || scheme === "gophers";
  let path = u.pathname || "/";
  let query = u.search;
  if (!gopher) {
    const fix = (s: string) =>
      s.replace(/%([0-9a-fA-F]{2})/g, (_, h: string) => {
        const c = String.fromCharCode(parseInt(h, 16));
        return UNRESERVED.test(c) ? c : "%" + h.toUpperCase();
      });
    path = fix(path);
    query = fix(query);
  }
  return `${scheme}://${auth}${host}${port}${path}${query}`;
}
