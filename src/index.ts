import { gemini, type GeminiOptions } from "./gemini.js";
import { spartan, type SpartanOptions } from "./spartan.js";
import { nex } from "./nex.js";
import { gopher, type GopherOptions } from "./gopher.js";
import { scroll, type ScrollOptions } from "./scroll.js";
import { textProtocol, type TextOptions } from "./text.js";
import { finger } from "./finger.js";
import type { SmolResponse } from "./response.js";
import { SmolError, sleep } from "./util.js";

export { gemini, type GeminiOptions } from "./gemini.js";
export { spartan, type SpartanOptions } from "./spartan.js";
export { nex, nexMimeType } from "./nex.js";
export { gopher, parseGopherUrl, parseGopherMenu, gopherMimeType, stripTerminator, type GopherItem, type GopherOptions, type GopherUrlParts } from "./gopher.js";
export { finger } from "./finger.js";
export { titan, type TitanOptions } from "./titan.js";
export { scroll, type ScrollOptions } from "./scroll.js";
export { textProtocol, type TextOptions } from "./text.js";
export { misfin, type MisfinOptions } from "./misfin.js";
export { identity, type Identity, type IdentityInput } from "./identity.js";
export { parseGemtext, type GemtextLine } from "./gemtext.js";
export { parseGemfeed, type Feed, type FeedEntry } from "./feed.js";
export { robots, parseRobots, Robots, RobotsCache, type RobotsAgent } from "./robots.js";
export { normalizeUrl, hostToASCII, DEFAULT_PORTS } from "./url.js";
export { SmolResponse, type Protocol } from "./response.js";
export { tofu, trustAll, MemoryPinStore, type TrustPolicy, type PinStore } from "./tofu.js";
export { cloudflareConnect, denoConnect, defaultConnect, streamConn, type Conn, type Connector } from "./socket.js";
export { SmolError, type BaseOptions } from "./util.js";

export interface RetryOptions {
  /** Retry when the connection fails or times out, up to this many times (default 0). Other errors are not retried. */
  retries?: number;
  /** Delay before the first retry in ms, doubled each time (default 500). */
  retryDelay?: number;
}

export type SmolOptions = GeminiOptions & SpartanOptions & GopherOptions & ScrollOptions & TextOptions & RetryOptions;

/**
 * Fetch any gemini://, spartan://, nex://, gopher://, gophers://, finger://, scroll:// or text:// URL.
 * (Titan and Misfin send data: use `titan()` / `misfin()`.)
 */
export async function smolFetch(url: string | URL, opts: SmolOptions = {}): Promise<SmolResponse> {
  const scheme = new URL(String(url)).protocol.slice(0, -1);
  const once = (): Promise<SmolResponse> => {
    switch (scheme) {
      case "gemini":
        return gemini(url, opts);
      case "spartan":
        return spartan(url, opts);
      case "nex":
        return nex(url, opts);
      case "gopher":
      case "gophers":
        return gopher(url, opts);
      case "finger":
        return finger(url, opts);
      case "scroll":
        return scroll(url, opts);
      case "text":
        return textProtocol(url, opts);
      default:
        return Promise.reject(new TypeError(`unsupported scheme: ${scheme}`));
    }
  };
  let delay = opts.retryDelay ?? 500;
  for (let left = opts.retries ?? 0; ; left--) {
    try {
      return await once();
    } catch (e) {
      if (left <= 0 || !(e instanceof SmolError) || (e.code !== "connect" && e.code !== "timeout")) throw e;
      await sleep(delay, opts.signal);
      delay *= 2;
    }
  }
}
