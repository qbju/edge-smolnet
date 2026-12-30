import { LazyReadFunctionReadQueue, startTls } from "./vendor/subtls.js";
import { defaultConnect } from "./socket.js";
import type { Identity } from "./identity.js";
import { startTls12 } from "./tls12.js";
import { trustAll, type TrustPolicy } from "./tofu.js";
import { BaseOptions, SmolError, readAll, sha256Hex, withConn, type Reader } from "./util.js";
import type { Target } from "./url.js";

export interface TlsOptions extends BaseOptions {
  /** Certificate trust decision (default: accept all). See `tofu()`. */
  trust?: TrustPolicy;
  /** Client certificate, sent when the server asks for one. Build it with `identity()`. */
  identity?: Identity;
  /** "1.3" only, "1.2" only, or (default) TLS 1.3 with a TLS 1.2 retry when the server refuses 1.3. */
  tlsVersion?: "1.2" | "1.3";
}

const DUMMY_ROOTS = { index: {}, data: new Uint8Array(0) };

type Session = { read(): Promise<Uint8Array | undefined>; write(d: Uint8Array): Promise<void>; userCert: Uint8Array };

/** Marks a TLS 1.3 handshake failure (alert, or a ServerHello subtls could not read): retried with TLS 1.2. */
class Refused13 extends Error {}

/** One TLS request/response exchange (TLS 1.3, falling back to 1.2); returns the raw response and the server's fingerprint. */
export async function tlsExchange(
  t: Target,
  request: Uint8Array,
  opts: TlsOptions,
): Promise<{ buf: Uint8Array; fingerprint: string }> {
  return tlsSession(t, request, opts, async (read, fingerprint) => ({ buf: await readAll(read, opts.maxBytes ?? 4 << 20), fingerprint }));
}

/**
 * Opens TLS (1.3, falling back to 1.2), checks trust, sends `request`, then hands the response reader to `consume`.
 * `detach` keeps the connection open after `consume` returns (for streamed bodies) and gives its close function.
 */
export async function tlsSession<R>(
  t: Target,
  request: Uint8Array,
  opts: TlsOptions,
  consume: (read: Reader, fingerprint: string, detach: () => () => void) => Promise<R>,
): Promise<R> {
  const connect = opts.connect ?? defaultConnect;
  const run = (v12: boolean) =>
    withConn(connect, t.host, t.port, opts, async (conn, detach) => {
      let tls: Session;
      if (v12) tls = await startTls12(conn, t.isIP ? undefined : t.host, opts.identity);
      else {
        const q = new LazyReadFunctionReadQueue(() => conn.read());
        try {
          tls = await startTls(
            t.host,
            DUMMY_ROOTS,
            (n, m) => q.read(n, m),
            (d) => void conn.write(d).catch(() => {}),
            { useSNI: !t.isIP, clientCert: opts.identity },
          );
        } catch (e) {
          throw e instanceof SmolError ? e : new Refused13(String((e as Error)?.message ?? e));
        }
      }
      const fingerprint = await sha256Hex(tls.userCert);
      if (!(await (opts.trust ?? trustAll)(t.host, t.port, fingerprint))) {
        throw new SmolError(`certificate for ${t.host}:${t.port} is not trusted (${fingerprint})`, "untrusted");
      }
      await tls.write(request);
      let gotData = false;
      const read: Reader = async () => {
        try {
          const v = await tls.read();
          if (v) gotData = true;
          return v;
        } catch (e) {
          // many servers close the TCP stream without close_notify
          if (gotData) return undefined;
          throw e;
        }
      };
      return consume(read, fingerprint, detach);
    });
  if (opts.tlsVersion === "1.2") return run(true);
  try {
    return await run(false);
  } catch (e) {
    if (!(e instanceof Refused13)) throw e;
    if (opts.tlsVersion === "1.3") throw new SmolError(`TLS 1.3 handshake failed: ${e.message}`, "protocol");
    try {
      return await run(true);
    } catch (e2) {
      if (e2 instanceof SmolError && e2.code !== "protocol") throw e2;
      throw new SmolError(`TLS handshake failed (1.3: ${e.message}; 1.2: ${(e2 as Error).message})`, "protocol");
    }
  }
}

/** Parses a Gemini-style "NN meta" header. */
export function geminiHeader(header: string, proto: string): { status: string; meta: string } {
  const m = /^(\d\d)(?:[ \t]+(.*))?$/.exec(header);
  if (!m) throw new SmolError(`bad ${proto} header: ${header.slice(0, 80)}`, "protocol");
  return { status: m[1], meta: (m[2] ?? "").trim() };
}
