/** A byte stream to a server. Adapters turn a runtime's TCP API into this. */
export interface Conn {
  /** Next chunk, or undefined at end of stream. */
  read(): Promise<Uint8Array | undefined>;
  write(data: Uint8Array): Promise<void>;
  close(): void;
}

/** Opens a plain TCP connection. */
export type Connector = (host: string, port: number) => Promise<Conn>;

/** Wraps a WHATWG readable/writable pair (Cloudflare Workers sockets, Deno conns). */
export function streamConn(
  readable: ReadableStream<Uint8Array>,
  writable: WritableStream<Uint8Array>,
  close: () => void,
): Conn {
  const r = readable.getReader();
  const w = writable.getWriter();
  return {
    async read() {
      const { value, done } = await r.read();
      return done ? undefined : value;
    },
    write: (d) => w.write(d),
    close() {
      try {
        close();
      } catch {
        /* already closed */
      }
    },
  };
}

/** Cloudflare Workers: `cloudflare:sockets`. */
export const cloudflareConnect: Connector = async (host, port) => {
  const mod = "cloudflare:sockets";
  const { connect } = (await import(/* @vite-ignore */ /* webpackIgnore: true */ mod)) as {
    connect: (a: { hostname: string; port: number }) => {
      readable: ReadableStream<Uint8Array>;
      writable: WritableStream<Uint8Array>;
      opened: Promise<unknown>;
      close(): Promise<void>;
    };
  };
  const s = connect({ hostname: host, port });
  await s.opened;
  return streamConn(s.readable, s.writable, () => void s.close().catch(() => {}));
};

/** Deno / Deno Deploy: `Deno.connect`. */
export const denoConnect: Connector = async (host, port) => {
  // deno-lint-ignore no-explicit-any
  const D = (globalThis as any).Deno;
  const c = await D.connect({ hostname: host, port });
  return streamConn(c.readable, c.writable, () => c.close());
};

/** Picks an adapter for the current runtime. Node users import `edge-smolnet/node`. */
export const defaultConnect: Connector = async (host, port) => {
  // deno-lint-ignore no-explicit-any
  if ((globalThis as any).Deno?.connect) return denoConnect(host, port);
  return cloudflareConnect(host, port);
};
