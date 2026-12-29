import { LazyReadFunctionReadQueue, startTls } from "./vendor/subtls.js";
import { defaultConnect } from "./socket.js";
import type { Identity } from "./identity.js";
import { trustAll, type TrustPolicy } from "./tofu.js";
import { BaseOptions, SmolError, readAll, sha256Hex, withConn } from "./util.js";
import type { Target } from "./url.js";

export interface TlsOptions extends BaseOptions {
  /** Certificate trust decision (default: accept all). See `tofu()`. */
  trust?: TrustPolicy;
  /** Client certificate, sent when the server asks for one. Build it with `identity()`. */
  identity?: Identity;
}

const DUMMY_ROOTS = { index: {}, data: new Uint8Array(0) };

/** One TLS 1.3 request/response exchange; returns the raw response and the server's fingerprint. */
export async function tlsExchange(
  t: Target,
  request: Uint8Array,
  opts: TlsOptions,
): Promise<{ buf: Uint8Array; fingerprint: string }> {
  const connect = opts.connect ?? defaultConnect;
  return withConn(connect, t.host, t.port, opts, async (conn) => {
    const q = new LazyReadFunctionReadQueue(() => conn.read());
    const tls = await startTls(
      t.host,
      DUMMY_ROOTS,
      (n, m) => q.read(n, m),
      (d) => void conn.write(d).catch(() => {}),
      { useSNI: !t.isIP, clientCert: opts.identity },
    );
    const fingerprint = await sha256Hex(tls.userCert);
    if (!(await (opts.trust ?? trustAll)(t.host, t.port, fingerprint))) {
      throw new SmolError(`certificate for ${t.host}:${t.port} is not trusted (${fingerprint})`, "untrusted");
    }
    await tls.write(request);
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
    return { buf, fingerprint };
  });
}

/** Parses a Gemini-style "NN meta" header. */
export function geminiHeader(header: string, proto: string): { status: string; meta: string } {
  const m = /^(\d\d)(?:[ \t]+(.*))?$/.exec(header);
  if (!m) throw new SmolError(`bad ${proto} header: ${header.slice(0, 80)}`, "protocol");
  return { status: m[1], meta: (m[2] ?? "").trim() };
}
