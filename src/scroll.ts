import { SmolResponse } from "./response.js";
import { geminiHeader, tlsExchange, type TlsOptions } from "./tls.js";
import { SmolError, td, te } from "./util.js";
import { target } from "./url.js";

export interface ScrollOptions extends TlsOptions {
  /** Acceptable languages, most preferred first (BCP 47). Default ["en"]. */
  languages?: string[];
  /** Requested views, sent after a tab (current AuraGem servers require the tab). Default none. */
  views?: string[];
  /** Send a metadata request ("+" before the language list) instead of fetching the document. */
  metadata?: boolean;
  /** Follow 3x redirects, up to this many (default 5, 0 to return them). */
  maxRedirects?: number;
}

/** Fetch a scroll:// URL (TLS, default port 5699). Success responses carry `res.scroll` metadata. */
export async function scroll(input: string | URL, opts: ScrollOptions = {}): Promise<SmolResponse> {
  let url = String(input);
  const max = opts.maxRedirects ?? 5;
  for (let hop = 0; ; hop++) {
    const res = await scrollOnce(url, opts);
    if (res.status[0] !== "3" || max === 0) return res;
    if (hop >= max) throw new SmolError(`too many redirects (last: ${res.meta})`, "redirect");
    url = new URL(res.meta, url).toString();
  }
}

/** Splits off `n` CRLF/LF-terminated lines. */
function takeLines(buf: Uint8Array, n: number): { lines: string[]; rest: Uint8Array } {
  const lines: string[] = [];
  let i = 0;
  while (lines.length < n) {
    const j = buf.indexOf(10, i);
    if (j < 0) {
      lines.push(td.decode(buf.subarray(i)).replace(/\r$/, ""));
      i = buf.length;
      continue;
    }
    lines.push(td.decode(buf.subarray(i, j)).replace(/\r$/, ""));
    i = j + 1;
  }
  return { lines, rest: buf.subarray(i) };
}

async function scrollOnce(url: string, opts: ScrollOptions): Promise<SmolResponse> {
  const t = target(url, "scroll", 5699);
  const req = t.url.toString();
  const langs = (opts.languages ?? ["en"]).join(",");
  const views = (opts.views ?? []).join(",");
  const line = `${req} ${opts.metadata ? "+" : ""}${langs}\t${views}\r\n`;
  const { buf, fingerprint } = await tlsExchange(t, te.encode(line), opts);
  const first = takeLines(buf, 1);
  const { status, meta } = geminiHeader(first.lines[0], "Scroll");
  if (status[0] !== "2") return new SmolResponse(req, "scroll", status, meta, first.rest, fingerprint);
  const m = takeLines(first.rest, 3);
  let rest = m.rest;
  // newer servers add a line listing the available language(view) alternates, e.g. "en(text/scrollmenu),ja(text/gemini)"
  let alternates: string[] | undefined;
  const peek = takeLines(rest, 1);
  if (/^[A-Za-z]{1,8}(-[A-Za-z0-9]{1,8})*\([^()\s]+\)(,[A-Za-z]{1,8}(-[A-Za-z0-9]{1,8})*\([^()\s]+\))*$/.test(peek.lines[0])) {
    alternates = peek.lines[0].split(",");
    rest = peek.rest;
  }
  const res = new SmolResponse(req, "scroll", status, meta, rest, fingerprint);
  res.scroll = { author: m.lines[0], published: m.lines[1], modified: m.lines[2], alternates };
  return res;
}
