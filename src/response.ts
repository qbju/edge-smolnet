import { charsetOf, decode } from "./util.js";
import { gopherMimeType } from "./gopher.js";
import { nexMimeType } from "./nex.js";

export type Protocol = "gemini" | "spartan" | "nex" | "gopher" | "titan" | "scroll" | "misfin" | "text" | "finger" | "gophers";

/** A response from any smolnet protocol. */
export class SmolResponse {
  /** Scroll only: the metadata lines of a success response. */
  scroll?: { author: string; published: string; modified: string; alternates?: string[] };
  /** With `{ stream: true }`: the body as a stream (`body` is then empty). Cancel it to close the connection. */
  stream?: ReadableStream<Uint8Array>;

  constructor(
    /** Final URL after redirects. */
    readonly url: string,
    readonly protocol: Protocol,
    /** Protocol status as sent (Gemini/Titan/Scroll/Misfin/Text "20", Spartan "2"); "" for Nex/Gopher, which have none. */
    readonly status: string,
    /** Gemini/Spartan meta: MIME type for success, message or target otherwise. */
    readonly meta: string,
    readonly body: Uint8Array,
    /** TLS protocols (Gemini, Titan, Scroll, Misfin, Text over TLS): SHA-256 of the server's leaf certificate DER, lowercase hex. */
    readonly fingerprint?: string,
  ) {}

  /** True for a success status (Gemini 2x, Spartan 2, any Nex/Gopher/Finger reply). */
  get ok(): boolean {
    return this.status === "" || this.status[0] === "2";
  }

  /** MIME type: from meta for Gemini/Spartan successes, guessed from the item type (Gopher) or path (Nex). */
  get mimeType(): string {
    if (this.protocol === "gopher" || this.protocol === "gophers") return gopherMimeType(this.meta);
    if (this.protocol === "finger") return "text/plain";
    if (this.protocol === "nex") return nexMimeType(new URL(this.url).pathname);
    if (this.ok && this.meta) return this.meta.split(";")[0].trim();
    return "";
  }

  text(): string {
    return decode(this.body, charsetOf(this.meta));
  }
}
