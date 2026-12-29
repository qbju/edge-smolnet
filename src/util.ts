import type { Conn, Connector } from "./socket.js";

export const te = new TextEncoder();
export const td = new TextDecoder();

export function concat(chunks: Uint8Array[]): Uint8Array {
  let n = 0;
  for (const c of chunks) n += c.length;
  const out = new Uint8Array(n);
  let o = 0;
  for (const c of chunks) {
    out.set(c, o);
    o += c.length;
  }
  return out;
}

export class SmolError extends Error {
  constructor(message: string, readonly code: "timeout" | "connect" | "protocol" | "too_large" | "redirect" | "untrusted") {
    super(message);
    this.name = "SmolError";
  }
}

export interface BaseOptions {
  /** TCP adapter. Defaults to Cloudflare Workers or Deno, detected at runtime. */
  connect?: Connector;
  /** Whole-request timeout in ms (default 15000). */
  timeout?: number;
  /** Max response bytes (default 4 MiB). */
  maxBytes?: number;
  /** Max ms to wait for the TCP connection itself (default: same as timeout). */
  connectTimeout?: number;
  /** Abort the request. */
  signal?: AbortSignal;
}

/** Runs fn with a connection that is always closed, bounded by timeout/signal. */
export async function withConn<T>(
  connect: Connector,
  host: string,
  port: number,
  opts: BaseOptions,
  fn: (c: Conn) => Promise<T>,
): Promise<T> {
  let conn: Conn | undefined;
  let timer: ReturnType<typeof setTimeout> | undefined;
  const ms = opts.timeout ?? 15000;
  let onAbort: (() => void) | undefined;
  const stop = new Promise<never>((_, rej) => {
    timer = setTimeout(() => rej(new SmolError(`${host}:${port} timed out after ${ms} ms`, "timeout")), ms);
    const sig = opts.signal;
    if (sig) {
      onAbort = () => rej(sig.reason ?? new Error("aborted"));
      if (sig.aborted) onAbort();
      else sig.addEventListener("abort", onAbort, { once: true });
    }
  });
  try {
    return await Promise.race([
      (async () => {
        const ct = opts.connectTimeout;
        let ctimer: ReturnType<typeof setTimeout> | undefined;
        const pending = connect(host, port).catch((e: unknown) => {
          const err = e as { code?: string; message?: string; errors?: { code?: string }[] };
          const why = err?.code ?? err?.errors?.[0]?.code ?? err?.message ?? String(e);
          throw new SmolError(`${host}:${port}: cannot connect (${why})`, "connect");
        });
        conn = await (ct === undefined
          ? pending
          : Promise.race([
              pending,
              new Promise<never>((_, rej) => {
                ctimer = setTimeout(() => {
                  pending.then((c) => c.close(), () => {});
                  rej(new SmolError(`${host}:${port} connect timed out after ${ct} ms`, "timeout"));
                }, ct);
              }),
            ]).finally(() => clearTimeout(ctimer)));
        return fn(conn);
      })(),
      stop,
    ]);
  } finally {
    clearTimeout(timer);
    if (onAbort) opts.signal?.removeEventListener("abort", onAbort);
    conn?.close();
  }
}

export async function readAll(read: () => Promise<Uint8Array | undefined>, max: number): Promise<Uint8Array> {
  const chunks: Uint8Array[] = [];
  let n = 0;
  for (;;) {
    const v = await read();
    if (v === undefined) break;
    n += v.length;
    if (n > max) throw new SmolError(`response larger than ${max} bytes`, "too_large");
    chunks.push(v);
  }
  return concat(chunks);
}

/** Splits "header\r\n" from body bytes. */
export function splitHeader(buf: Uint8Array): { header: string; body: Uint8Array } {
  const i = buf.indexOf(10);
  if (i < 0) return { header: td.decode(buf).trim(), body: new Uint8Array(0) };
  return { header: td.decode(buf.subarray(0, i)).replace(/\r$/, ""), body: buf.subarray(i + 1) };
}

export function charsetOf(meta: string): string {
  const m = /charset=([^;\s]+)/i.exec(meta);
  return m ? m[1].replace(/"/g, "") : "utf-8";
}

export function decode(body: Uint8Array, charset = "utf-8"): string {
  try {
    return new TextDecoder(charset).decode(body);
  } catch {
    return td.decode(body);
  }
}

export async function sha256Hex(data: Uint8Array): Promise<string> {
  const h = new Uint8Array(await crypto.subtle.digest("SHA-256", data as Uint8Array<ArrayBuffer>));
  return [...h].map((b) => b.toString(16).padStart(2, "0")).join("");
}
