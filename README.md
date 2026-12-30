# edge-smolnet

Speak **Gemini, Titan, Scroll, Misfin, Spartan, Nex, Gopher (and gophers://), Finger and Text Protocol** from edge runtimes — Cloudflare Workers, Deno (Deploy), and Node.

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
| `gopher()` | 70 | selector (+ `\t` search) | RFC 4266 URLs, `%09` search; `meta` = item type; `parseGopherMenu`; `gophers://` = the same over TLS (`trust`, `fingerprint`) |
| `finger()` | 79 | user | `finger://host/user` or `finger://user@host`; `finger://host/` lists users where allowed |
| `titan(url, body)` | 1965 | TLS + `url;size=N;mime=T[;token=X]` + body | upload (empty body = delete); `mime`, `token`, `identity` |
| `textProtocol()` | 1961 | URL (+ TLS 1.3 on 1965) | `transport: "tcp" \| "tls"` (port 1965 implies TLS), no Noise; status 20/30/40, redirects followed; `downgrade: true` retries a failed TLS request over TCP (never by default); `parseGemtext` can pick out the `=>` links |
| `scroll()` | 5699 | TLS + `url langs\tviews` | `languages`, `views`, `metadata`; `res.scroll` = author, published, modified, alternates |
| `misfin(to, message)` | 1958 | TLS + Misfin(C) `addr\tlen` + body (or `version: "B"`) | needs `identity`; `meta` of a 20 is the recipient's fingerprint |

`smolFetch(url, opts)` dispatches on the scheme for the fetch protocols (gemini, spartan, nex, gopher, gophers, finger, scroll, text). Every call returns a `SmolResponse`:
`url`, `protocol`, `status`, `meta`, `body` (Uint8Array), `ok`, `mimeType`, `text()`, `fingerprint` (TLS protocols), `scroll` (Scroll metadata) and `stream` (with `stream: true`).

Common options: `connect` (socket adapter), `timeout` (ms, default 15000), `connectTimeout` (ms, for the TCP connect alone), `maxBytes` (default 4 MiB), `signal`, `stream`.
`smolFetch` also takes `retries` (default 0) and `retryDelay` (ms, default 500, doubling): only connection failures and timeouts are retried.
`gemini()` takes `slowDownRetries` (default 0) to wait out `44 SLOW DOWN` and try again, up to `maxSlowDownWait` (ms, default 60000) per wait.

## Streaming

Some capsules never finish a response — live chat like `gemini://chat.mozz.us/stream`, radio, long logs. With `stream: true`
the call returns as soon as the header arrives and the body comes as `res.stream`:

```js
const res = await gemini("gemini://chat.mozz.us/stream", { stream: true });
for await (const chunk of res.stream) console.log(new TextDecoder().decode(chunk));
```

`timeout` covers connecting and the header only. The stream stays open until the server closes it, you cancel it
(`reader.cancel()`, or breaking out of `for await`), or `signal` aborts; `maxBytes` does not apply. Only success responses
are streamed (Gemini/Text 20, Spartan 2, every Nex/Gopher/Finger reply); anything else is buffered as usual.
On Workers, an open stream holds one of the request's 6 sockets.

## Feeds

`parseGemfeed(text, base, mime?)` reads a Gemini subscription page (link lines whose label starts with `YYYY-MM-DD`)
or an Atom feed, newest first:

```js
const res = await smolFetch("gemini://skyjake.fi/gemlog/");
const { title, entries } = parseGemfeed(res.text(), res.url, res.mimeType);
// entries: [{ url, date: "2026-11-16", title }, …]
```

## Being a good crawler (robots.txt)

Gemini's robots.txt uses virtual user agents: `archiver`, `indexer`, `researcher` and `webproxy`.

```js
import { RobotsCache } from "@qbju/edge-smolnet";
const robots = new RobotsCache(["webproxy"]); // caches each capsule's robots.txt for an hour
if (await robots.allows("gemini://example.org/private/")) { /* fetch it */ }
```

`parseRobots(text).allows(pathOrUrl, ...agents)` works on a robots.txt you already have; `robots(url)` fetches one.
Rules for the named agents and `*` all apply; the longest match wins. A missing robots.txt allows everything.

## URLs

`normalizeUrl(url)` gives one spelling per resource, for de-duplication and cache keys: lowercase scheme and host,
punycode for IDNs, default port dropped, `.`/`..` resolved, empty path → `/`, fragment removed, percent-escapes
tidied (Gopher selectors are left byte-exact). Requests to internationalized hosts (`gemini://日本.jp/`) now go out in
punycode, as the Gemini spec asks, instead of WHATWG's percent-encoded form.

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
spartan://mozz.us, nex://nightfall.city, gopher.floodgap.com (incl. Veronica-2 search), finger://happynetbox.com, streaming from chat.mozz.us and robots.txt from kennedy.gemi.dev; client certificates (P-256, P-384, Ed25519, RSA), Titan, Misfin B/C, gophers:// and streaming against local servers.

Used by [SmolXNG](https://smolxng.i2p.workers.dev/).
