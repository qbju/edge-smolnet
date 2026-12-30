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
  /** Abort the request (and, with `stream`, the open body stream). */
  signal?: AbortSignal;
  /**
   * Return the body as `res.stream` (a ReadableStream) instead of buffering it in `res.body`.
   * `timeout` then covers connecting and the response header only; the stream stays open until the server
   * closes it, you cancel it, or `signal` aborts. `maxBytes` is not applied to a stream. Non-success
   * responses (no body worth streaming) are still buffered.
   */
  stream?: boolean;
}

export type Reader = () => Promise<Uint8Array | undefined>;

/** Runs fn with a connection that is always closed, bounded by timeout/signal. */
export async function withConn<T>(
  connect: Connector,
  host: string,
  port: number,
  opts: BaseOptions,
  fn: (c: Conn, detach: () => () => void) => Promise<T>,
): Promise<T> {
  let conn: Conn | undefined;
  let kept = false;
  // keeps the connection open past this call (for streamed bodies); returns its close function
  const detach = () => {
    kept = true;
    const c = conn!;
    return () => c.close();
  };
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
        return fn(conn, detach);
      })(),
      stop,
    ]);
  } finally {
    clearTimeout(timer);
    if (onAbort) opts.signal?.removeEventListener("abort", onAbort);
    if (!kept) conn?.close();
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

/** Reads until `lines` newlines have arrived (or EOF); returns everything read so far. */
export async function readHead(read: Reader, lines = 1, max = 8192): Promise<Uint8Array> {
  const chunks: Uint8Array[] = [];
  let n = 0;
  let seen = 0;
  for (;;) {
    const v = await read();
    if (v === undefined) break;
    chunks.push(v);
    n += v.length;
    for (const b of v) if (b === 10) seen++;
    if (seen >= lines) break;
    if (n > max) throw new SmolError(`response header longer than ${max} bytes`, "protocol");
  }
  return concat(chunks);
}

/** A ReadableStream over the rest of a connection; `first` is what was already read past the header. */
export function bodyStream(first: Uint8Array, read: Reader, close: () => void, signal?: AbortSignal): ReadableStream<Uint8Array> {
  let done = false;
  const finish = () => {
    if (done) return;
    done = true;
    signal?.removeEventListener("abort", onAbort);
    close();
  };
  let ctl: ReadableStreamDefaultController<Uint8Array> | undefined;
  const onAbort = () => {
    try {
      ctl?.error(signal?.reason ?? new Error("aborted"));
    } catch {
      /* already closed */
    }
    finish();
  };
  return new ReadableStream<Uint8Array>({
    start(c) {
      ctl = c;
      if (signal?.aborted) return onAbort();
      signal?.addEventListener("abort", onAbort, { once: true });
      if (first.length) c.enqueue(first);
    },
    async pull(c) {
      try {
        const v = await read();
        if (v === undefined) {
          c.close();
          finish();
        } else if (v.length) c.enqueue(v);
      } catch (e) {
        if (done) return;
        c.error(e);
        finish();
      }
    },
    cancel() {
      finish();
    },
  });
}

/**
 * Reads a response: the header line (when the protocol has one) and the body, buffered or, with
 * `opts.stream` and a successful header, as a stream.
 */
export async function readResponse(
  read: Reader,
  opts: BaseOptions,
  detach: () => () => void,
  hasHeader: boolean,
  streamable: (header: string) => boolean = () => true,
): Promise<{ header: string; body: Uint8Array; stream?: ReadableStream<Uint8Array> }> {
  const max = opts.maxBytes ?? 4 << 20;
  if (!opts.stream) {
    const buf = await readAll(read, max);
    return hasHeader ? splitHeader(buf) : { header: "", body: buf };
  }
  let header = "";
  let rest: Uint8Array = new Uint8Array(0);
  if (hasHeader) {
    ({ header, body: rest } = splitHeader(await readHead(read)));
    if (!streamable(header)) return { header, body: concat([rest, await readAll(read, max)]) };
  }
  const close = detach();
  return { header, body: new Uint8Array(0), stream: bodyStream(rest, read, close, opts.signal) };
}

/** Waits ms, rejecting early when signal aborts. */
export function sleep(ms: number, signal?: AbortSignal): Promise<void> {
  return new Promise((res, rej) => {
    if (signal?.aborted) return rej(signal.reason ?? new Error("aborted"));
    const t = setTimeout(() => {
      signal?.removeEventListener("abort", ab);
      res();
    }, ms);
    const ab = () => {
      clearTimeout(t);
      rej(signal?.reason ?? new Error("aborted"));
    };
    signal?.addEventListener("abort", ab, { once: true });
  });
}
