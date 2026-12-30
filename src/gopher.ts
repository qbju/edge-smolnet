import { defaultConnect } from "./socket.js";
import { SmolResponse } from "./response.js";
import { readResponse, te, td, withConn } from "./util.js";
import { tlsSession, type TlsOptions } from "./tls.js";
import { target } from "./url.js";

/** `trust` and `identity` apply to gophers:// (Gopher over TLS) only. */
export interface GopherOptions extends TlsOptions {
  /** Search string for type-7 items (otherwise taken from `%09…` or `?…` in the URL). */
  query?: string;
}

export interface GopherUrlParts {
  host: string;
  port: number;
  type: string;
  selector: string;
  query?: string;
  /** True for gophers:// (Gopher over TLS). */
  tls: boolean;
}

/** Splits gopher://host:port/<type><selector>[%09<search>] (RFC 4266); gophers:// too. */
export function parseGopherUrl(input: string | URL): GopherUrlParts {
  const tls = new URL(String(input)).protocol === "gophers:";
  const t = target(input, tls ? "gophers" : "gopher", 70);
  let path = decodeURIComponent(t.url.pathname.replace(/^\//, ""));
  let query: string | undefined;
  const tab = path.indexOf("\t");
  if (tab >= 0) {
    query = path.slice(tab + 1).split("\t")[0];
    path = path.slice(0, tab);
  }
  if (query === undefined && t.url.search) query = decodeURIComponent(t.url.search.slice(1));
  const type = path ? path[0] : "1";
  return { host: t.host, port: t.port, type, selector: path.slice(1), query, tls };
}

/**
 * Fetch a gopher:// or gophers:// (TLS) URL. The response carries the item type in `meta` (e.g. "1" for a menu).
 * With `stream`, the closing "." line of text items is left in.
 */
export async function gopher(input: string | URL, opts: GopherOptions = {}): Promise<SmolResponse> {
  const p = parseGopherUrl(input);
  const q = opts.query ?? p.query;
  const line = te.encode((q !== undefined && q !== "" ? `${p.selector}\t${q}` : p.selector) + "\r\n");
  const done = (r: { body: Uint8Array; stream?: ReadableStream<Uint8Array> }, fingerprint?: string) => {
    const body = !r.stream && isTextType(p.type) ? stripTerminator(r.body) : r.body;
    const res = new SmolResponse(String(input), p.tls ? "gophers" : "gopher", "", p.type, body, fingerprint);
    if (r.stream) res.stream = r.stream;
    return res;
  };
  if (p.tls) {
    const t = target(input, "gophers", 70);
    return tlsSession(t, line, opts, async (read, fp, detach) => done(await readResponse(read, opts, detach, false), fp));
  }
  const connect = opts.connect ?? defaultConnect;
  return withConn(connect, p.host, p.port, opts, async (conn, detach) => {
    await conn.write(line);
    return done(await readResponse(() => conn.read(), opts, detach, false));
  });
}

function isTextType(t: string) {
  return t === "0" || t === "1" || t === "7" || t === "h";
}

/** Drops the lone "." line that ends a text/menu response, keeping the newline before it. */
export function stripTerminator(b: Uint8Array): Uint8Array {
  const tail = td.decode(b.subarray(Math.max(0, b.length - 4)));
  const m = /(^|\n)\.\r?\n?$/.exec(tail);
  if (!m) return b;
  return b.subarray(0, b.length - (tail.length - m.index - m[1].length));
}

export interface GopherItem {
  type: string;
  display: string;
  selector: string;
  host: string;
  port: number;
  /** gopher:// URL for the item, or the target of a `URL:` selector; undefined for info lines. */
  url?: string;
}

/** Parses a Gopher menu (type 1/7 response). */
export function parseGopherMenu(text: string): GopherItem[] {
  const out: GopherItem[] = [];
  for (let ln of text.split("\n")) {
    ln = ln.replace(/\r$/, "");
    if (ln === "" || ln === ".") continue;
    const type = ln[0];
    const [display = "", selector = "", host = "", port = "70"] = ln.slice(1).split("\t");
    const item: GopherItem = { type, display, selector, host, port: Number(port.trim()) || 70 };
    if (type !== "i" && type !== "3" && host) {
      if (selector.startsWith("URL:")) item.url = selector.slice(4);
      else {
        const hp = item.port === 70 ? host : `${host}:${item.port}`;
        item.url = `gopher://${hp}/${type}${encodeURI(selector).replace(/%25/g, "%")}`;
      }
    }
    out.push(item);
  }
  return out;
}

/** MIME type for a Gopher item type. */
export function gopherMimeType(type: string): string {
  return (
    {
      "0": "text/plain", "1": "text/gophermap", "7": "text/gophermap", h: "text/html", g: "image/gif",
      I: "image/*", p: "image/png", s: "audio/*", ";": "video/*", d: "application/pdf", "9": "application/octet-stream",
    } as Record<string, string>
  )[type] ?? "application/octet-stream";
}
