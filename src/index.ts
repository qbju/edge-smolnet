import { gemini, type GeminiOptions } from "./gemini.js";
import { spartan, type SpartanOptions } from "./spartan.js";
import { nex } from "./nex.js";
import { gopher, type GopherOptions } from "./gopher.js";
import { scroll, type ScrollOptions } from "./scroll.js";
import { textProtocol, type TextOptions } from "./text.js";
import type { SmolResponse } from "./response.js";

export { gemini, type GeminiOptions } from "./gemini.js";
export { spartan, type SpartanOptions } from "./spartan.js";
export { nex, nexMimeType } from "./nex.js";
export { gopher, parseGopherUrl, parseGopherMenu, gopherMimeType, stripTerminator, type GopherItem, type GopherOptions } from "./gopher.js";
export { titan, type TitanOptions } from "./titan.js";
export { scroll, type ScrollOptions } from "./scroll.js";
export { textProtocol, type TextOptions } from "./text.js";
export { misfin, type MisfinOptions } from "./misfin.js";
export { identity, type Identity, type IdentityInput } from "./identity.js";
export { parseGemtext, type GemtextLine } from "./gemtext.js";
export { SmolResponse, type Protocol } from "./response.js";
export { tofu, trustAll, MemoryPinStore, type TrustPolicy, type PinStore } from "./tofu.js";
export { cloudflareConnect, denoConnect, defaultConnect, streamConn, type Conn, type Connector } from "./socket.js";
export { SmolError, type BaseOptions } from "./util.js";

export type SmolOptions = GeminiOptions & SpartanOptions & GopherOptions & ScrollOptions & TextOptions;

/** Fetch any gemini://, spartan://, nex://, gopher://, scroll:// or text:// URL. (Titan and Misfin send data: use `titan()` / `misfin()`.) */
export function smolFetch(url: string | URL, opts: SmolOptions = {}): Promise<SmolResponse> {
  const scheme = new URL(String(url)).protocol.slice(0, -1);
  switch (scheme) {
    case "gemini":
      return gemini(url, opts);
    case "spartan":
      return spartan(url, opts);
    case "nex":
      return nex(url, opts);
    case "gopher":
      return gopher(url, opts);
    case "scroll":
      return scroll(url, opts);
    case "text":
      return textProtocol(url, opts);
    default:
      return Promise.reject(new TypeError(`unsupported scheme: ${scheme}`));
  }
}
