import { defaultConnect } from "./socket.js";
import { SmolResponse } from "./response.js";
import { BaseOptions, SmolError, concat, readResponse, te, withConn } from "./util.js";
import { target } from "./url.js";

export interface SpartanOptions extends BaseOptions {
  /** Upload data. Defaults to the URL's query string (decoded), as Spartan clients do for `=:` prompts. */
  data?: string | Uint8Array;
  /** Follow status-3 redirects, up to this many (default 5, 0 to return them). */
  maxRedirects?: number;
}

/** Fetch a spartan:// URL (plain TCP, default port 300). */
export async function spartan(input: string | URL, opts: SpartanOptions = {}): Promise<SmolResponse> {
  let url = String(input);
  const max = opts.maxRedirects ?? 5;
  for (let hop = 0; ; hop++) {
    const res = await spartanOnce(url, opts);
    if (res.status !== "3" || max === 0) return res;
    if (hop >= max) throw new SmolError(`too many redirects (last: ${res.meta})`, "redirect");
    const next = new URL(String(url));
    next.search = "";
    url = new URL(res.meta, next).toString();
    opts = { ...opts, data: "" };
  }
}

async function spartanOnce(url: string, opts: SpartanOptions): Promise<SmolResponse> {
  const t = target(url, "spartan", 300);
  const raw = opts.data ?? (t.url.search ? decodeURIComponent(t.url.search.slice(1)) : "");
  const data = typeof raw === "string" ? te.encode(raw) : raw;
  const path = t.url.pathname || "/";
  const connect = opts.connect ?? defaultConnect;
  return withConn(connect, t.host, t.port, opts, async (conn, detach) => {
    await conn.write(concat([te.encode(`${t.host} ${path} ${data.length}\r\n`), data]));
    const r = await readResponse(() => conn.read(), opts, detach, true, (h) => /^2( |$)/.test(h));
    const m = /^([2-5])(?: (.*))?$/.exec(r.header);
    if (!m) throw new SmolError(`bad Spartan header: ${r.header.slice(0, 80)}`, "protocol");
    const res = new SmolResponse(t.url.toString(), "spartan", m[1], (m[2] ?? "").trim(), r.body);
    if (r.stream) res.stream = r.stream;
    return res;
  });
}
