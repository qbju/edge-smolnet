/** Decides whether to trust a Gemini server's certificate. */
export type TrustPolicy = (host: string, port: number, fingerprint: string) => boolean | Promise<boolean>;

/** Accept every certificate (the default; check `response.fingerprint` yourself if you care). */
export const trustAll: TrustPolicy = () => true;

/** Minimal key-value storage, e.g. a Workers KV namespace, a Map, or localStorage-like wrapper. */
export interface PinStore {
  get(key: string): Promise<string | null | undefined> | string | null | undefined;
  put(key: string, value: string): Promise<unknown> | unknown;
}

/** Trust on first use: remembers each host's fingerprint and rejects a later change. */
export function tofu(store: PinStore = new MemoryPinStore()): TrustPolicy {
  return async (host, port, fp) => {
    const key = `tofu:${host.toLowerCase()}:${port}`;
    const known = await store.get(key);
    if (!known) {
      await store.put(key, fp);
      return true;
    }
    return known === fp;
  };
}

export class MemoryPinStore implements PinStore {
  private m = new Map<string, string>();
  get(k: string): string | undefined {
    return this.m.get(k);
  }
  put(k: string, v: string): void {
    this.m.set(k, v);
  }
}
