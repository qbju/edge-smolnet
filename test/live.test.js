// Live network tests (Node adapter). Skip with SMOL_OFFLINE=1.
import { test } from "node:test";
import assert from "node:assert/strict";
import { smolFetch, nodeConnect, parseGemtext, parseGopherMenu, tofu, MemoryPinStore } from "../dist/node.js";

const live = process.env.SMOL_OFFLINE ? test.skip : test;
const o = { connect: nodeConnect, timeout: 20000 };

live("gemini: geminiprotocol.net", async () => {
  const r = await smolFetch("gemini://geminiprotocol.net/", o);
  assert.equal(r.status, "20");
  assert.match(r.mimeType, /text\/gemini/);
  assert.match(r.fingerprint, /^[0-9a-f]{64}$/);
  assert.ok(parseGemtext(r.text(), r.url).some((l) => l.type === "link"));
});

live("gemini: ML-DSA cert (tlgs.one) + input status", async () => {
  const r = await smolFetch("gemini://tlgs.one/search", o);
  assert.equal(r.status[0], "1");
});

live("gemini: TLS 1.2-only server (posixcafe.org) via fallback", async () => {
  const r = await smolFetch("gemini://posixcafe.org/", o);
  assert.equal(r.status, "20");
  assert.match(r.fingerprint, /^[0-9a-f]{64}$/);
});

live("gemini: forced TLS 1.2 gives the same pin as TLS 1.3", async () => {
  const a = await smolFetch("gemini://geminiprotocol.net/", o);
  const b = await smolFetch("gemini://geminiprotocol.net/", { ...o, tlsVersion: "1.2" });
  assert.equal(b.status, "20");
  assert.equal(a.fingerprint, b.fingerprint);
});

live("gemini: TOFU rejects a changed fingerprint", async () => {
  const store = new MemoryPinStore();
  store.put("tofu:kennedy.gemi.dev:1965", "00".repeat(32));
  await assert.rejects(smolFetch("gemini://kennedy.gemi.dev/", { ...o, trust: tofu(store) }), /not trusted/);
});

live("spartan: mozz.us", async () => {
  const r = await smolFetch("spartan://mozz.us/", o);
  assert.equal(r.status, "2");
  assert.ok(r.text().length > 0);
});

live("spartan: query becomes upload data", async () => {
  const r = await smolFetch("spartan://l3.f5.si:37130/search?gopher", o);
  assert.equal(r.status, "2");
  assert.match(r.text(), /Search: gopher/);
});

live("gopher: floodgap menu + veronica search", async () => {
  const m = await smolFetch("gopher://gopher.floodgap.com/", o);
  assert.ok(parseGopherMenu(m.text()).some((i) => i.url));
  const s = await smolFetch("gopher://gopher.floodgap.com/7/v2/vs%09smolnet", o);
  assert.match(s.text(), /smolnet/i);
});

live("nex: nightfall.city", async () => {
  const r = await smolFetch("nex://nightfall.city/", o);
  assert.ok(r.text().includes("=>"));
});
