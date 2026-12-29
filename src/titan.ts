import { SmolResponse } from "./response.js";
import { geminiHeader, tlsExchange, type TlsOptions } from "./tls.js";
import { concat, splitHeader, te } from "./util.js";
import { target } from "./url.js";

export interface TitanOptions extends TlsOptions {
  /** MIME type of the upload (default text/gemini when the body is a string, else application/octet-stream). */
  mime?: string;
  /** Upload token, if the server uses tokens instead of (or as well as) client certificates. */
  token?: string;
}

/**
 * Upload to a titan:// URL (Gemini's upload companion, TLS on port 1965). An empty body asks the
 * server to delete the resource. Many servers want a client certificate: pass `identity`.
 * The response is a Gemini header, often a 3x redirect to the gemini:// page; it is returned as-is.
 */
export async function titan(
  input: string | URL,
  body: string | Uint8Array,
  opts: TitanOptions = {},
): Promise<SmolResponse> {
  const data = typeof body === "string" ? te.encode(body) : body;
  const raw = String(input);
  // drop any ;size/;mime/;token the caller left in the path; we write our own
  const base = raw.replace(/;(size|mime|token)=[^;?#]*/g, "");
  const t = target(base, "titan", 1965);
  const mime = opts.mime ?? (typeof body === "string" ? "text/gemini" : "application/octet-stream");
  let req = `${t.url.toString().replace(/[?#].*$/, "")};size=${data.length};mime=${mime}`;
  if (opts.token) req += `;token=${encodeURIComponent(opts.token)}`;
  const { buf, fingerprint } = await tlsExchange(t, concat([te.encode(req + "\r\n"), data]), opts);
  const { header, body: rest } = splitHeader(buf);
  const { status, meta } = geminiHeader(header, "Titan");
  return new SmolResponse(req, "titan", status, meta, rest, fingerprint);
}
