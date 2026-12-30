# edge-smolnet

Speak **Gemini, Titan, Scroll, Misfin, Spartan, Nex, Gopher and Text Protocol** from edge runtimes — Cloudflare Workers, Deno (Deploy), and Node.

エッジ環境（Cloudflare Workers など）から Smolnet を叩くためのライブラリ。

The hard part is Gemini: it requires TLS, but almost every capsule uses a self-signed certificate, and
Workers' built-in TLS (`connect(..., { secureTransport: "on" })`) refuses those. edge-smolnet speaks
TLS 1.3 in JavaScript on top of a plain TCP socket, so self-signed (and even ML-DSA) certificates work,
and hands you the certificate fingerprint so you can do Gemini-style **TOFU** pinning.

```sh
npm i @qbju/edge-smolnet        # npm
deno add jsr:@qbju/edge-smolnet  # JSR (Deno, Bun, Node via npx jsr add)
```

```js
import { smolFetch, parseGemtext } from "@qbju/edge-smolnet";

export default {
  async fetch() {
    const res = await smolFetch("gemini://geminiprotocol.net/");
    // res.status "20", res.meta "text/gemini", res.fingerprint "136ecd60…"
    const links = parseGemtext(res.text(), res.url).filter((l) => l.type === "link");
    return Response.json(links);
  },
};
```

## Protocols

| | default port | request | notes |
|---|---|---|---|
| `gemini()` | 1965 | TLS 1.3 + URL | redirects followed (`maxRedirects`), `trust` policy, `fingerprint` |
| `spartan()` | 300 | `host path length` + data | `?query` or `opts.data` is the upload body; redirects followed |
| `nex()` | 1900 | path | directories are `=>` lists → `parseGemtext` |
| `gopher()` | 70 | selector (+ `\t` search) | RFC 4266 URLs, `%09` search; `meta` = item type; `parseGopherMenu` |
| `titan(url, body)` | 1965 | TLS + `url;size=N;mime=T[;token=X]` + body | upload (empty body = delete); `mime`, `token`, `identity` |
| `textProtocol()` | 1961 | URL (+ TLS 1.3 on 1965) | `transport: "tcp" \| "tls"` (port 1965 implies TLS), no Noise; status 20/30/40, redirects followed; `parseGemtext` can pick out the `=>` links |
| `scroll()` | 5699 | TLS + `url langs\tviews` | `languages`, `views`, `metadata`; `res.scroll` = author, published, modified, alternates |
| `misfin(to, message)` | 1958 | TLS + Misfin(C) `addr\tlen` + body (or `version: "B"`) | needs `identity`; `meta` of a 20 is the recipient's fingerprint |

`smolFetch(url, opts)` dispatches on the scheme for the fetch protocols (gemini, spartan, nex, gopher, scroll, text). Every call returns a `SmolResponse`:
`url`, `protocol`, `status`, `meta`, `body` (Uint8Array), `ok`, `mimeType`, `text()`, `fingerprint` (TLS protocols) and `scroll` (Scroll metadata).

Common options: `connect` (socket adapter), `timeout` (ms, default 15000), `connectTimeout` (ms, for the TCP connect alone), `maxBytes` (default 4 MiB), `signal`.

## Runtimes

- **Cloudflare Workers** — works out of the box (`cloudflare:sockets`). Workers allow 6 open sockets per request; every call closes its socket on completion or timeout.
- **Deno / Deno Deploy** — works out of the box (`Deno.connect`).
- **Node.js** — import the Node entry, which adds a `net` adapter:

  ```js
  import { smolFetch, nodeConnect } from "@qbju/edge-smolnet/node";
  await smolFetch("gopher://gopher.floodgap.com/", { connect: nodeConnect });
  ```
- Anything else: pass your own `connect(host, port) => Promise<{ read, write, close }>`, or wrap WHATWG streams with `streamConn()`.

## Trust (TOFU)

No certificate is checked against a CA. By default every certificate is accepted and its SHA-256
fingerprint (of the leaf DER) is on `res.fingerprint`. To pin on first use:

```js
import { gemini, tofu } from "@qbju/edge-smolnet";

// any { get, put } store works: a Workers KV namespace, a Map wrapper, …
const trust = tofu(env.PINS);
const res = await gemini("gemini://kennedy.gemi.dev/", { trust }); // throws SmolError "untrusted" if the cert changes
```

The trust decision runs after the handshake and **before** the request is sent.

## Client certificates (identities)

Gemini identities, Titan uploads and Misfin all use TLS client certificates. Load one from PEM:

```js
import { identity, gemini, titan, misfin } from "@qbju/edge-smolnet";

const me = await identity(env.MISFIN_PEM);               // cert + key in one PEM, or { cert, key }
await gemini("gemini://example.org/account", { identity: me });
await titan("titan://example.org/notes.gmi", "# hello", { identity: me, token: env.TITAN_TOKEN });
const sent = await misfin("friend@example.org", "# Hi\nSent from a Worker.", { identity: me });
// sent.status "20", sent.meta = recipient certificate fingerprint
```

Keys: PKCS#8, SEC1 (`EC PRIVATE KEY`) or PKCS#1 (`RSA PRIVATE KEY`), unencrypted; ECDSA P-256/P-384, RSA (signed with RSA-PSS) and Ed25519.
The certificate is only sent when the server asks for one.

## Limits

- TLS: 1.3 first (P-256 key exchange, `TLS_AES_128_GCM_SHA256`). When a server refuses 1.3, the request is retried with TLS 1.2 (ECDHE P-256/P-384, RSA or ECDSA certificates, AES-GCM; the ServerKeyExchange signature is checked, so TOFU pins stay meaningful). `tlsVersion: "1.2" | "1.3"` pins one. Not supported: TLS 1.2 servers that only offer ChaCha20 or CBC, and X25519-only servers.
- The TLS code is a patched copy of [subtls](https://github.com/jawj/subtls) (MIT); its author calls it experimental. Fine for reading the smolnet; don't use it for secrets.

## Development

```sh
npm install
npm test            # builds, then runs parser tests + live network tests (SMOL_OFFLINE=1 to skip live)
```

Verified on Cloudflare Workers and Node 22 against scroll://auragem.ddns.net, geminiprotocol.net, tlgs.one (ML-DSA-87 cert), kennedy.gemi.dev,
spartan://mozz.us, nex://nightfall.city and gopher.floodgap.com (incl. Veronica-2 search); client certificates (P-256, P-384, Ed25519, RSA), Titan and Misfin B/C against a local TLS 1.3 server.

Used by [SmolXNG](https://smolxng.i2p.workers.dev/).
