import { SmolResponse } from "./response.js";
import { geminiHeader, tlsExchange, type TlsOptions } from "./tls.js";
import { SmolError, splitHeader, te } from "./util.js";
import { target } from "./url.js";

export interface GeminiOptions extends TlsOptions {
  /** Follow 3x redirects, up to this many (default 5, 0 to return them). */
  maxRedirects?: number;
}

/**
 * Fetch a gemini:// URL over TLS 1.3 implemented in JavaScript, so it works where the runtime's
 * own TLS refuses self-signed certificates (Cloudflare Workers). The certificate is not checked
 * against any CA; use `trust` (e.g. `tofu()`) or `response.fingerprint` to pin it.
 */
export async function gemini(input: string | URL, opts: GeminiOptions = {}): Promise<SmolResponse> {
  let url = String(input);
  const max = opts.maxRedirects ?? 5;
  for (let hop = 0; ; hop++) {
    const res = await geminiOnce(url, opts);
    if (res.status[0] !== "3" || max === 0) return res;
    if (hop >= max) throw new SmolError(`too many redirects (last: ${res.meta})`, "redirect");
    url = new URL(res.meta, url).toString();
  }
}

async function geminiOnce(url: string, opts: GeminiOptions): Promise<SmolResponse> {
  const t = target(url, "gemini", 1965);
  const req = t.url.toString();
  if (te.encode(req).length > 1024) throw new TypeError("Gemini request URL exceeds 1024 bytes");
  const { buf, fingerprint } = await tlsExchange(t, te.encode(req + "\r\n"), opts);
  const { header, body } = splitHeader(buf);
  const { status, meta } = geminiHeader(header, "Gemini");
  return new SmolResponse(req, "gemini", status, meta, body, fingerprint);
}
