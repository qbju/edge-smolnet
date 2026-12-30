import { gemini, type GeminiOptions } from "./gemini.js";
import { SmolError } from "./util.js";

/** Gemini's virtual user agents (gemini://geminiprotocol.net/docs/companion/robots.gmi), plus "*". */
export type RobotsAgent = "archiver" | "indexer" | "researcher" | "webproxy" | (string & {});

interface Rule {
  allow: boolean;
  path: string;
}

/** A parsed robots.txt. */
export class Robots {
  private groups: { agents: string[]; rules: Rule[] }[] = [];

  constructor(text = "") {
    let cur: { agents: string[]; rules: Rule[] } | undefined;
    let lastWasAgent = false;
    for (const raw of text.split("\n")) {
      const line = raw.replace(/#.*$/, "").trim();
      const m = /^([A-Za-z-]+)\s*:\s*(.*)$/.exec(line);
      if (!m) continue;
      const key = m[1].toLowerCase();
      const val = m[2].trim();
      if (key === "user-agent") {
        if (!cur || !lastWasAgent) this.groups.push((cur = { agents: [], rules: [] }));
        cur.agents.push(val.toLowerCase());
        lastWasAgent = true;
        continue;
      }
      lastWasAgent = false;
      if (!cur) continue;
      if (key === "disallow" && val) cur.rules.push({ allow: false, path: val });
      else if (key === "allow" && val) cur.rules.push({ allow: true, path: val });
    }
  }

  /**
   * Whether `path` (or a full URL) may be fetched by a client acting as these agents.
   * Rules from every group naming one of the agents or "*" apply; the longest matching rule wins, Allow on a tie.
   */
  allows(pathOrUrl: string, ...agents: RobotsAgent[]): boolean {
    let path = pathOrUrl;
    if (/^[a-z][a-z0-9+.-]*:\/\//i.test(path)) {
      const u = new URL(path);
      path = (u.pathname || "/") + u.search;
    }
    const want = new Set([...agents.map((a) => a.toLowerCase()), "*"]);
    let best: Rule | undefined;
    for (const g of this.groups) {
      if (!g.agents.some((a) => want.has(a))) continue;
      for (const r of g.rules) {
        if (!matches(r.path, path)) continue;
        if (!best || r.path.length > best.path.length || (r.path.length === best.path.length && r.allow)) best = r;
      }
    }
    return !best || best.allow;
  }
}

function matches(pattern: string, path: string): boolean {
  if (!pattern.includes("*") && !pattern.endsWith("$")) return path.startsWith(pattern);
  const re = pattern.replace(/[.+?^${}()|[\]\\]/g, "\\$&").replace(/\*/g, ".*").replace(/\\\$$/, "$");
  return new RegExp("^" + re).test(path);
}

/** Parses robots.txt text. */
export function parseRobots(text: string): Robots {
  return new Robots(text);
}

/**
 * Fetches gemini://host[:port]/robots.txt for a URL's capsule. A missing or non-text robots.txt allows everything;
 * a network error is thrown so callers can decide.
 */
export async function robots(url: string | URL, opts: GeminiOptions = {}): Promise<Robots> {
  const u = new URL(String(url));
  if (u.protocol !== "gemini:") throw new TypeError(`robots() reads Gemini capsules, got ${u.protocol}`);
  const res = await gemini(`gemini://${u.host}/robots.txt`, { ...opts, stream: false, maxBytes: opts.maxBytes ?? 512 << 10 });
  if (res.status[0] !== "2" || !res.mimeType.startsWith("text/")) return new Robots("");
  return new Robots(res.text());
}

/**
 * Caches robots.txt per capsule (default 1 hour) and answers "may I fetch this?".
 * Errors fetching robots.txt are treated as "allowed" unless `strict` is set.
 */
export class RobotsCache {
  private cache: Map<string, { at: number; robots: Promise<Robots> }> = new Map();

  constructor(
    private agents: RobotsAgent[],
    private opts: GeminiOptions & { ttl?: number; strict?: boolean } = {},
  ) {}

  async allows(url: string | URL): Promise<boolean> {
    const u = new URL(String(url));
    if (u.protocol !== "gemini:") return true;
    if (u.pathname === "/robots.txt") return true;
    const key = u.host.toLowerCase();
    const ttl = this.opts.ttl ?? 3600_000;
    let hit = this.cache.get(key);
    if (!hit || Date.now() - hit.at > ttl) {
      hit = {
        at: Date.now(),
        robots: robots(u, this.opts).catch((e: unknown) => {
          if (this.opts.strict) throw e instanceof SmolError ? e : new SmolError(String(e), "connect");
          return new Robots("");
        }),
      };
      this.cache.set(key, hit);
      if (this.cache.size > 1000) this.cache.delete(this.cache.keys().next().value!);
    }
    return (await hit.robots).allows(u.toString(), ...this.agents);
  }
}
