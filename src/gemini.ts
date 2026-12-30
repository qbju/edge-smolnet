import { SmolResponse } from "./response.js";
import { geminiHeader, tlsSession, type TlsOptions } from "./tls.js";
import { SmolError, readResponse, sleep, te } from "./util.js";
import { target } from "./url.js";

export interface GeminiOptions extends TlsOptions {
  /** Follow 3x redirects, up to this many (default 5, 0 to return them). */
  maxRedirects?: number;
  /**
   * On "44 SLOW DOWN", wait the number of seconds the server asks for and try again, up to this many times
   * (default 0: return the 44). Waits longer than `maxSlowDownWait` are not attempted.
   */
  slowDownRetries?: number;
  /** Longest wait honoured for a 44, in ms (default 60000). */
  maxSlowDownWait?: number;
}

/**
 * Fetch a gemini:// URL over TLS 1.3 implemented in JavaScript, so it works where the runtime's
 * own TLS refuses self-signed certificates (Cloudflare Workers). The certificate is not checked
 * against any CA; use `trust` (e.g. `tofu()`) or `response.fingerprint` to pin it.
 */
export async function gemini(input: string | URL, opts: GeminiOptions = {}): Promise<SmolResponse> {
  let url = String(input);
  const max = opts.maxRedirects ?? 5;
  let slow = opts.slowDownRetries ?? 0;
  for (let hop = 0; ; ) {
    const res = await geminiOnce(url, opts);
    if (res.status === "44" && slow > 0) {
      const secs = Number.parseInt(res.meta, 10);
      const ms = (Number.isFinite(secs) && secs > 0 ? secs : 1) * 1000;
      if (ms <= (opts.maxSlowDownWait ?? 60000)) {
        slow--;
        await sleep(ms, opts.signal);
        continue;
      }
    }
    if (res.status[0] !== "3" || max === 0) return res;
    if (++hop > max) throw new SmolError(`too many redirects (last: ${res.meta})`, "redirect");
    url = new URL(res.meta, url).toString();
  }
}

async function geminiOnce(url: string, opts: GeminiOptions): Promise<SmolResponse> {
  const t = target(url, "gemini", 1965);
  const req = t.url.toString();
  if (te.encode(req).length > 1024) throw new TypeError("Gemini request URL exceeds 1024 bytes");
  return tlsSession(t, te.encode(req + "\r\n"), opts, async (read, fingerprint, detach) => {
    const r = await readResponse(read, opts, detach, true, (h) => /^2\d(\s|$)/.test(h));
    const { status, meta } = geminiHeader(r.header, "Gemini");
    const res = new SmolResponse(req, "gemini", status, meta, r.body, fingerprint);
    if (r.stream) res.stream = r.stream;
    return res;
  });
}
