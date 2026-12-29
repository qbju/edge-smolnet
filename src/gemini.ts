import { LazyReadFunctionReadQueue, startTls } from "./vendor/subtls.js";
import { defaultConnect } from "./socket.js";
import { SmolResponse } from "./response.js";
import { trustAll, type TrustPolicy } from "./tofu.js";
import { BaseOptions, SmolError, readAll, sha256Hex, splitHeader, te, withConn } from "./util.js";
import { target } from "./url.js";

export interface GeminiOptions extends BaseOptions {
  /** Certificate trust decision (default: accept all). See `tofu()`. */
  trust?: TrustPolicy;
  /** Follow 3x redirects, up to this many (default 5, 0 to return them). */
  maxRedirects?: number;
}

const DUMMY_ROOTS = { index: {}, data: new Uint8Array(0) };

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
  const connect = opts.connect ?? defaultConnect;
  return withConn(connect, t.host, t.port, opts, async (conn) => {
    const q = new LazyReadFunctionReadQueue(() => conn.read());
    const tls = await startTls(
      t.host,
      DUMMY_ROOTS,
      (n, m) => q.read(n, m),
      (d) => void conn.write(d).catch(() => {}),
      { useSNI: !t.isIP },
    );
    const fingerprint = await sha256Hex(tls.userCert);
    if (!(await (opts.trust ?? trustAll)(t.host, t.port, fingerprint))) {
      throw new SmolError(`certificate for ${t.host}:${t.port} is not trusted (${fingerprint})`, "untrusted");
    }
    await tls.write(te.encode(req + "\r\n"));
    let gotData = false;
    const buf = await readAll(async () => {
      try {
        const v = await tls.read();
        if (v) gotData = true;
        return v;
      } catch (e) {
        // many servers close the TCP stream without close_notify
        if (gotData) return undefined;
        throw e;
      }
    }, opts.maxBytes ?? 4 << 20);
    const { header, body } = splitHeader(buf);
    const m = /^(\d\d)(?:[ \t]+(.*))?$/.exec(header);
    if (!m) throw new SmolError(`bad Gemini header: ${header.slice(0, 80)}`, "protocol");
    return new SmolResponse(req, "gemini", m[1], (m[2] ?? "").trim(), body, fingerprint);
  });
}
