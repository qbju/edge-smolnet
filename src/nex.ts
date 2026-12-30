import { defaultConnect } from "./socket.js";
import { SmolResponse } from "./response.js";
import { BaseOptions, readResponse, te, withConn } from "./util.js";
import { target } from "./url.js";

/** Fetch a nex:// URL (plain TCP, default port 1900). Directories (paths ending in "/") are `=>` link lists. */
export async function nex(input: string | URL, opts: BaseOptions = {}): Promise<SmolResponse> {
  const t = target(input, "nex", 1900);
  const path = t.url.pathname || "/";
  const connect = opts.connect ?? defaultConnect;
  return withConn(connect, t.host, t.port, opts, async (conn, detach) => {
    await conn.write(te.encode(path + "\r\n"));
    const r = await readResponse(() => conn.read(), opts, detach, false);
    const res = new SmolResponse(t.url.toString(), "nex", "", "", r.body);
    if (r.stream) res.stream = r.stream;
    return res;
  });
}

/** Best-guess MIME type for a Nex path. */
export function nexMimeType(path: string): string {
  if (path === "" || path.endsWith("/")) return "text/nex";
  return guessByExt(path);
}

export function guessByExt(path: string): string {
  const ext = /\.([a-z0-9]+)$/i.exec(path)?.[1]?.toLowerCase() ?? "";
  return (
    {
      gmi: "text/gemini", gemini: "text/gemini", txt: "text/plain", md: "text/markdown", html: "text/html",
      png: "image/png", jpg: "image/jpeg", jpeg: "image/jpeg", gif: "image/gif", webp: "image/webp",
      mp3: "audio/mpeg", ogg: "audio/ogg", pdf: "application/pdf", zip: "application/zip",
    } as Record<string, string>
  )[ext] ?? "text/plain";
}
