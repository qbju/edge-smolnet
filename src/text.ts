import { defaultConnect } from "./socket.js";
import { SmolResponse } from "./response.js";
import { tlsExchange, type TlsOptions } from "./tls.js";
import { BaseOptions, SmolError, readAll, splitHeader, te, withConn } from "./util.js";
import { target } from "./url.js";

export interface TextOptions extends TlsOptions {
  /**
   * "tcp" or "tls". Both use text:// URLs, so by default port 1965 means TLS and anything else plain TCP.
   * `trust` and `identity` apply to TLS only.
   */
  transport?: "tcp" | "tls";
  /** Follow 30 redirects, up to this many (default 5, 0 to return them). */
  maxRedirects?: number;
}

/**
 * Fetch a text:// URL (Text Protocol, https://textprotocol.org/) over plain TCP (port 1961) or TLS (port 1965).
 * A redirect never downgrades from TLS to plain TCP. The Noise transport is not supported.
 */
export async function textProtocol(input: string | URL, opts: TextOptions = {}): Promise<SmolResponse> {
  let url = String(input);
  const max = opts.maxRedirects ?? 5;
  let transport = opts.transport ?? (target(url, "text", 1961).port === 1965 ? "tls" : "tcp");
  for (let hop = 0; ; hop++) {
    const res = await textOnce(url, { ...opts, transport });
    if (res.status !== "30" || max === 0) return res;
    if (hop >= max) throw new SmolError(`too many redirects (last: ${res.meta})`, "redirect");
    url = new URL(res.meta, res.url).toString();
    if (target(url, "text", 1961).port === 1965) transport = "tls";
  }
}

async function textOnce(url: string, opts: TextOptions): Promise<SmolResponse> {
  // requests are NFC-normalized; an empty path is sent as "/"
  const tls = opts.transport === "tls";
  const t = target(url.normalize("NFC"), "text", tls ? 1965 : 1961);
  if (!t.url.pathname) t.url.pathname = "/";
  t.url.hash = "";
  const req = t.url.toString();
  const request = te.encode(req + "\r\n");
  if (tls) {
    const { buf, fingerprint } = await tlsExchange(t, request, opts);
    return parse(req, buf, fingerprint);
  }
  const connect = opts.connect ?? defaultConnect;
  return withConn(connect, t.host, t.port, opts, async (conn) => {
    await conn.write(request);
    return parse(req, await readAll(() => conn.read(), opts.maxBytes ?? 4 << 20));
  });
}

function parse(url: string, buf: Uint8Array, fingerprint?: string): SmolResponse {
  const { header, body } = splitHeader(buf);
  const m = /^(20|30|40)(?: (.*))?$/.exec(header);
  if (!m) throw new SmolError(`bad Text Protocol header: ${header.slice(0, 80)}`, "protocol");
  return new SmolResponse(url, "text", m[1], (m[2] ?? "").trim(), body, fingerprint);
}
