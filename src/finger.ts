import { defaultConnect } from "./socket.js";
import { SmolResponse } from "./response.js";
import { BaseOptions, readResponse, te, withConn } from "./util.js";
import { target } from "./url.js";

/**
 * Fetch a finger:// URL (RFC 1288 over plain TCP, default port 79).
 * The query is `finger://host/user` or `finger://user@host`; `finger://host/` lists users where the server allows it.
 */
export async function finger(input: string | URL, opts: BaseOptions = {}): Promise<SmolResponse> {
  const t = target(input, "finger", 79);
  const user = decodeURIComponent(t.url.username || t.url.pathname.replace(/^\//, ""));
  if (/[\r\n]/.test(user)) throw new TypeError("finger query must not contain line breaks");
  const connect = opts.connect ?? defaultConnect;
  return withConn(connect, t.host, t.port, opts, async (conn, detach) => {
    await conn.write(te.encode(user + "\r\n"));
    const r = await readResponse(() => conn.read(), opts, detach, false);
    const res = new SmolResponse(t.url.toString(), "finger", "", "", r.body);
    if (r.stream) res.stream = r.stream;
    return res;
  });
}
