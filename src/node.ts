import { connect as netConnect } from "node:net";
import type { Conn, Connector } from "./socket.js";

/** Node.js adapter: `smolFetch(url, { connect: nodeConnect })`. */
export const nodeConnect: Connector = (host, port) =>
  new Promise<Conn>((resolve, reject) => {
    const s = netConnect({ host, port });
    const queue: Uint8Array[] = [];
    const waiters: ((v: Uint8Array | undefined) => void)[] = [];
    let ended = false;
    let failure: Error | undefined;
    const flush = () => {
      while (waiters.length && (queue.length || ended)) waiters.shift()!(queue.shift());
    };
    s.on("data", (d: Buffer) => {
      queue.push(new Uint8Array(d.buffer, d.byteOffset, d.byteLength));
      flush();
    });
    s.on("end", () => {
      ended = true;
      flush();
    });
    s.on("close", () => {
      ended = true;
      flush();
    });
    s.once("error", (e) => {
      failure = e;
      ended = true;
      reject(e);
      flush();
    });
    s.once("connect", () =>
      resolve({
        read: () =>
          queue.length || ended
            ? failure && !queue.length
              ? Promise.reject(failure)
              : Promise.resolve(queue.shift())
            : new Promise((r) => waiters.push(r)),
        write: (d) => new Promise((res, rej) => s.write(d, (e) => (e ? rej(e) : res()))),
        close: () => s.destroy(),
      }),
    );
  });

export * from "./index.js";
