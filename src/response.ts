import { charsetOf, decode } from "./util.js";

export type Protocol = "gemini" | "spartan" | "nex" | "gopher";

/** A response from any smolnet protocol. */
export class SmolResponse {
  constructor(
    /** Final URL after redirects. */
    readonly url: string,
    readonly protocol: Protocol,
    /** Protocol status as sent (Gemini "20", Spartan "2"); "" for Nex/Gopher, which have none. */
    readonly status: string,
    /** Gemini/Spartan meta: MIME type for success, message or target otherwise. */
    readonly meta: string,
    readonly body: Uint8Array,
    /** Gemini only: SHA-256 of the server's leaf certificate DER, lowercase hex. */
    readonly fingerprint?: string,
  ) {}

  /** True for a success status (Gemini 2x, Spartan 2, any Nex/Gopher reply). */
  get ok(): boolean {
    return this.status === "" || this.status[0] === "2";
  }

  /** MIME type: from meta when the protocol sends one, otherwise guessed. */
  get mimeType(): string {
    if (this.meta && this.ok && this.status) return this.meta.split(";")[0].trim();
    return "";
  }

  text(): string {
    return decode(this.body, charsetOf(this.meta));
  }
}
