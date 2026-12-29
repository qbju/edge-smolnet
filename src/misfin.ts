import { SmolResponse } from "./response.js";
import { geminiHeader, tlsExchange, type TlsOptions } from "./tls.js";
import type { Identity } from "./identity.js";
import { concat, splitHeader, te } from "./util.js";
import { target } from "./url.js";

export interface MisfinOptions extends TlsOptions {
  /** Your Misfin identity (required by every Misfin server). */
  identity: Identity;
  /** "C" (default): length-prefixed, up to 16 KiB. "B": the message on the request line, up to 2048 bytes. */
  version?: "B" | "C";
}

/**
 * Send a Misfin message (TLS, default port 1958). `to` is "mailbox@host" or "misfin://mailbox@host[:port]".
 * The message is gemtext. On success, status is "20" and `meta` is the recipient's certificate fingerprint.
 */
export async function misfin(to: string, message: string, opts: MisfinOptions): Promise<SmolResponse> {
  const url = to.startsWith("misfin://") ? to : `misfin://${to}`;
  const t = target(url, "misfin", 1958);
  if (!t.url.username) throw new TypeError("Misfin address needs a mailbox: mailbox@host");
  const addr = `misfin://${t.url.username}@${t.url.host}`;
  const body = te.encode(message);
  let req: Uint8Array;
  if ((opts.version ?? "C") === "B") {
    req = te.encode(`${addr} ${message}\r\n`);
    if (req.length > 2048) throw new TypeError("Misfin(B) messages are limited to 2048 bytes; use version C");
  } else {
    if (body.length > 16384) throw new TypeError("Misfin(C) messages are limited to 16384 bytes");
    req = concat([te.encode(`${addr}\t${body.length}\r\n`), body]);
  }
  const { buf, fingerprint } = await tlsExchange(t, req, opts);
  const { header, body: rest } = splitHeader(buf);
  const { status, meta } = geminiHeader(header, "Misfin");
  return new SmolResponse(addr, "misfin", status, meta, rest, fingerprint);
}
