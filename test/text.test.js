// Text Protocol against a local TCP server (no network needed).
import { test } from "node:test";
import assert from "node:assert/strict";
import { createServer } from "node:net";
import { once } from "node:events";
import { createServer as createTlsServer } from "node:tls";
import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { smolFetch, textProtocol, nodeConnect } from "../dist/node.js";

test("text://", async (t) => {
  const seen = [];
  const server = createServer((s) => {
    s.once("data", (d) => {
      const req = d.toString();
      seen.push(req);
      const path = new URL(req.trim()).pathname;
      if (path === "/old") s.end("30 /new\r\n");
      else if (path === "/loop") s.end("30 /loop\r\n");
      else if (path === "/missing") s.end("40 NOK\r\n");
      else if (path === "/bad") s.end("51 nope\r\n");
      else s.end("20 text/plain;charset=utf-8;\r\nhello\r\n");
    });
  });
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  t.after(() => server.close());
  const base = `text://127.0.0.1:${server.address().port}`;
  const o = { connect: nodeConnect, timeout: 2000 };

  const root = await smolFetch(base, o);
  assert.equal(seen.at(-1), `${base}/\r\n`);
  assert.equal(root.protocol, "text");
  assert.equal(root.status, "20");
  assert.equal(root.mimeType, "text/plain");
  assert.equal(root.text(), "hello\r\n");

  await textProtocol(`${base}/cafe\u0301#frag`, o);
  assert.equal(seen.at(-1), `${base}/caf%C3%A9\r\n`);

  const moved = await textProtocol(`${base}/old`, o);
  assert.equal(moved.url, `${base}/new`);
  assert.equal((await textProtocol(`${base}/old`, { ...o, maxRedirects: 0 })).status, "30");
  await assert.rejects(textProtocol(`${base}/loop`, o), { code: "redirect" });

  const missing = await textProtocol(`${base}/missing`, o);
  assert.equal(missing.ok, false);
  assert.equal(missing.meta, "NOK");
  await assert.rejects(textProtocol(`${base}/bad`, o), { code: "protocol" });
});

test("text:// over TLS", async (t) => {
  const dir = mkdtempSync(join(tmpdir(), "text-tls-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const key = join(dir, "key.pem");
  const cert = join(dir, "cert.pem");
  execFileSync("openssl", ["req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes",
    "-subj", "/CN=localhost", "-days", "1", "-keyout", key, "-out", cert], { stdio: "ignore" });
  const server = createTlsServer({ key: readFileSync(key), cert: readFileSync(cert), minVersion: "TLSv1.3" }, (s) => {
    s.once("data", (d) => {
      if (new URL(d.toString().trim()).pathname === "/old") s.end("30 /new\r\n");
      else s.end("20 text/plain\r\nsecret\r\n");
    });
  });
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  t.after(() => server.close());
  const base = `text://127.0.0.1:${server.address().port}`;
  const o = { connect: nodeConnect, timeout: 5000, transport: "tls" };

  const res = await textProtocol(`${base}/old`, o);
  assert.equal(res.url, `${base}/new`);
  assert.equal(res.text(), "secret\r\n");
  assert.match(res.fingerprint, /^[0-9a-f]{64}$/);
  await assert.rejects(textProtocol(base, { ...o, trust: () => false }), { code: "untrusted" });

  // port 1965 selects TLS by itself (checked through the connector: the request starts with a TLS record)
  let first;
  const spy = async (host, port) => ({
    read: async () => undefined,
    write: async (d) => void (first ??= d[0]),
    close() {},
  });
  await assert.rejects(textProtocol("text://example.invalid:1965/", { connect: spy, timeout: 2000 }));
  assert.equal(first, 0x16);
});
