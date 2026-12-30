// 0.4.0 features against local servers (no network needed).
import { test } from "node:test";
import assert from "node:assert/strict";
import { createServer } from "node:net";
import { once } from "node:events";
import { createServer as createTlsServer } from "node:tls";
import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  smolFetch, gemini, finger, gopher, textProtocol, nodeConnect, normalizeUrl, hostToASCII,
  parseGemfeed, parseRobots, RobotsCache,
} from "../dist/node.js";

const o = { connect: nodeConnect, timeout: 4000 };

function keyPair(t) {
  const dir = mkdtempSync(join(tmpdir(), "esn-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const key = join(dir, "k.pem"), cert = join(dir, "c.pem");
  execFileSync("openssl", ["req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes",
    "-subj", "/CN=localhost", "-days", "1", "-keyout", key, "-out", cert], { stdio: "ignore" });
  return { key: readFileSync(key), cert: readFileSync(cert) };
}

async function listen(t, server) {
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  t.after(() => server.close());
  return server.address().port;
}

async function collect(stream) {
  const out = [];
  for await (const c of stream) out.push(Buffer.from(c));
  return Buffer.concat(out).toString();
}

test("gemini: stream, slow down, robots", async (t) => {
  let slow = 0;
  const sockets = new Set();
  const port = await listen(t, createTlsServer({ ...keyPair(t), minVersion: "TLSv1.3" }, (s) => {
    sockets.add(s);
    s.on("close", () => sockets.delete(s));
    s.on("error", () => {});
    s.once("data", (d) => {
      const path = new URL(d.toString().trim()).pathname;
      if (path === "/stream") {
        s.write("20 text/gemini\r\nfirst\n");
        let i = 0;
        const iv = setInterval(() => {
          if (s.destroyed) return clearInterval(iv);
          s.write(`line ${i++}\n`);
        }, 30);
        s.on("close", () => clearInterval(iv));
      } else if (path === "/slow") {
        if (slow++ < 1) s.end("44 1\r\n");
        else s.end("20 text/plain\r\nfinally\n");
      } else if (path === "/robots.txt") {
        s.end("20 text/plain\r\nUser-agent: webproxy\nDisallow: /private\nUser-agent: *\nDisallow: /all-bots\n");
      } else if (path === "/missing") s.end("51 not found\r\n");
      else s.end("20 text/plain\r\nok\n");
    });
  }));
  const base = `gemini://127.0.0.1:${port}`;

  // streaming: the request returns at the header, the body keeps coming
  const res = await gemini(`${base}/stream`, { ...o, stream: true, timeout: 1000 });
  assert.equal(res.status, "20");
  assert.equal(res.body.length, 0);
  const reader = res.stream.getReader();
  let text = "";
  const dec = new TextDecoder();
  const start = Date.now();
  while (!text.includes("line 40")) text += dec.decode((await reader.read()).value);
  assert.ok(Date.now() - start > 1000, "stream outlives the request timeout");
  assert.ok(text.startsWith("first\n"));
  await reader.cancel();
  await new Promise((r) => setTimeout(r, 100));
  assert.equal(sockets.size, 0, "cancel closes the connection");

  // non-2x responses are buffered even with stream
  const miss = await gemini(`${base}/missing`, { ...o, stream: true });
  assert.equal(miss.status, "51");
  assert.equal(miss.stream, undefined);

  // abort closes a stream
  const ac = new AbortController();
  const r2 = await gemini(`${base}/stream`, { ...o, stream: true, signal: ac.signal });
  ac.abort();
  await assert.rejects(collect(r2.stream));

  // 44 slow down
  assert.equal((await gemini(`${base}/slow`, o)).status, "44");
  slow = 0;
  const t0 = Date.now();
  const ok = await gemini(`${base}/slow`, { ...o, slowDownRetries: 2 });
  assert.equal(ok.text(), "finally\n");
  assert.ok(Date.now() - t0 >= 900);
  slow = 0;
  assert.equal((await gemini(`${base}/slow`, { ...o, slowDownRetries: 2, maxSlowDownWait: 100 })).status, "44");

  // robots
  const rc = new RobotsCache(["webproxy"], o);
  assert.equal(await rc.allows(`${base}/private/x`), false);
  assert.equal(await rc.allows(`${base}/all-bots`), false);
  assert.equal(await rc.allows(`${base}/public`), true);
  assert.equal(await new RobotsCache(["indexer"], o).allows(`${base}/private/x`), true);
});

test("finger, gophers, nex stream", async (t) => {
  const seen = [];
  const fport = await listen(t, createServer((s) => s.once("data", (d) => {
    seen.push(d.toString());
    s.end(`Login: ${d.toString().trim() || "(list)"}\r\n`);
  })));
  const r = await smolFetch(`finger://127.0.0.1:${fport}/alice`, o);
  assert.equal(r.protocol, "finger");
  assert.equal(r.mimeType, "text/plain");
  assert.equal(r.text(), "Login: alice\r\n");
  assert.equal((await finger(`finger://bob@127.0.0.1:${fport}`, o)).text(), "Login: bob\r\n");
  assert.equal((await finger(`finger://127.0.0.1:${fport}/`, o)).text(), "Login: (list)\r\n");

  const gport = await listen(t, createTlsServer({ ...keyPair(t) }, (s) => s.once("data", (d) => {
    s.end(`iselector=${d.toString().trim()}\t\t\t\r\n.\r\n`);
  })));
  const g = await smolFetch(`gophers://127.0.0.1:${gport}/1/menu`, o);
  assert.equal(g.protocol, "gophers");
  assert.equal(g.mimeType, "text/gophermap");
  assert.equal(g.text(), "iselector=/menu\t\t\t\r\n");
  assert.match(g.fingerprint, /^[0-9a-f]{64}$/);
  const gs = await gopher(`gophers://127.0.0.1:${gport}/1/menu`, { ...o, stream: true });
  assert.equal(await collect(gs.stream), "iselector=/menu\t\t\t\r\n.\r\n");
});

test("text downgrade and retries", async (t) => {
  const port = await listen(t, createServer((s) => s.once("data", () => s.end("20 text/plain\r\nplain\n"))));
  // a TLS request to a plain server fails the handshake; downgrade retries over TCP on the same port
  await assert.rejects(textProtocol(`text://127.0.0.1:${port}/`, { ...o, transport: "tls", timeout: 1500 }));
  const r = await textProtocol(`text://127.0.0.1:${port}/`, { ...o, transport: "tls", downgrade: true, timeout: 1500 });
  assert.equal(r.text(), "plain\n");
  assert.equal(r.fingerprint, undefined);

  let calls = 0;
  const flaky = async (host, p) => {
    if (calls++ < 2) throw Object.assign(new Error("refused"), { code: "ECONNREFUSED" });
    return nodeConnect(host, p);
  };
  const ok = await smolFetch(`text://127.0.0.1:${port}/`, { ...o, connect: flaky, retries: 2, retryDelay: 10 });
  assert.equal(ok.text(), "plain\n");
  calls = 0;
  await assert.rejects(smolFetch(`text://127.0.0.1:${port}/`, { ...o, connect: flaky, retries: 1, retryDelay: 10 }), { code: "connect" });
});

test("normalizeUrl / IDN", () => {
  assert.equal(hostToASCII("bücher.example"), "xn--bcher-kva.example");
  assert.equal(hostToASCII("%E6%97%A5%E6%9C%AC.JP"), "xn--wgv71a.jp");
  assert.equal(normalizeUrl("GEMINI://Example.COM:1965/a/./b/../c?%7euser#frag"), "gemini://example.com/a/c?~user");
  assert.equal(normalizeUrl("gemini://example.com"), "gemini://example.com/");
  assert.equal(normalizeUrl("gemini://example.com:1966/x%2fy"), "gemini://example.com:1966/x%2Fy");
  assert.equal(normalizeUrl("gemini://日本.jp/"), "gemini://xn--wgv71a.jp/");
  assert.equal(normalizeUrl("spartan://h:300/"), "spartan://h/");
  assert.equal(normalizeUrl("gopher://h:70/0/a%20b"), "gopher://h/0/a%20b");
  assert.equal(normalizeUrl("text://h:1961/"), "text://h/");
});

test("parseGemfeed", () => {
  const g = parseGemfeed(`# My gemlog\n\n## notes on things\n=> /a.gmi 2026-12-01 Older post\n=> b.gmi 2026-12-29 - Newer\n=> /about.gmi About\n`, "gemini://ex.org/log/");
  assert.equal(g.title, "My gemlog");
  assert.equal(g.subtitle, "notes on things");
  assert.equal(g.format, "gemsub");
  assert.deepEqual(g.entries, [
    { url: "gemini://ex.org/log/b.gmi", date: "2026-12-29", title: "Newer" },
    { url: "gemini://ex.org/a.gmi", date: "2026-12-01", title: "Older post" },
  ]);
  const a = parseGemfeed(`<?xml version="1.0"?><feed xmlns="http://www.w3.org/2005/Atom"><title>Feed &amp; co</title>
<entry><title>One</title><link href="one.gmi"/><updated>2026-12-01T00:00:00Z</updated></entry>
<entry><title><![CDATA[Two <b>]]></title><link rel="alternate" href="gemini://ex.org/two.gmi"/><updated>2026-12-02T00:00:00Z</updated><summary>s</summary></entry></feed>`, "gemini://ex.org/");
  assert.equal(a.format, "atom");
  assert.equal(a.title, "Feed & co");
  assert.equal(a.entries[0].title, "Two <b>");
  assert.equal(a.entries[0].summary, "s");
  assert.equal(a.entries[1].url, "gemini://ex.org/one.gmi");
});

test("parseRobots", () => {
  const r = parseRobots("User-agent: archiver\nUser-agent: indexer\nDisallow: /\nAllow: /pub\n\nUser-agent: *\nDisallow: /cgi-bin/\nDisallow: /*.zip$\n");
  assert.equal(r.allows("/x", "indexer"), false);
  assert.equal(r.allows("/pub/x", "indexer"), true);
  assert.equal(r.allows("/x", "webproxy"), true);
  assert.equal(r.allows("/cgi-bin/q", "webproxy"), false);
  assert.equal(r.allows("gemini://h/f.zip", "webproxy"), false);
  assert.equal(r.allows("/f.zip.txt", "webproxy"), true);
});
