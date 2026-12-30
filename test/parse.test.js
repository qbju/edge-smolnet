import { test } from "node:test";
import assert from "node:assert/strict";
import { parseGemtext, parseGopherUrl, parseGopherMenu } from "../dist/index.js";

test("parseGemtext", () => {
  const l = parseGemtext("# Hi\n=> /a A\n=: /q Ask\n```x\ncode\n```\n* item\n> q", "gemini://h/x/");
  assert.deepEqual(l[1], { type: "link", url: "gemini://h/a", label: "A" });
  assert.equal(l[2].type, "prompt");
  assert.deepEqual(l[3], { type: "pre", alt: "x", text: "code" });
});

test("parseGopherUrl", () => {
  assert.deepEqual(parseGopherUrl("gopher://h:7070/7/v2/vs%09cats"), { host: "h", port: 7070, type: "7", selector: "/v2/vs", query: "cats", tls: false });
  assert.equal(parseGopherUrl("gopher://h").type, "1");
});

test("parseGopherMenu", () => {
  const m = parseGopherMenu("1Docs\t/docs\tex.org\t70\r\niinfo\t\terror.host\t1\r\nhWeb\tURL:https://x\tex.org\t70\r\n.\r\n");
  assert.equal(m[0].url, "gopher://ex.org/1/docs");
  assert.equal(m[1].url, undefined);
  assert.equal(m[2].url, "https://x");
});

import { SmolResponse } from "../dist/index.js";
import { stripTerminator } from "../dist/index.js";

test("stripTerminator keeps the last newline and drops the dot line", () => {
  const te = new TextEncoder(), td = new TextDecoder();
  assert.equal(td.decode(stripTerminator(te.encode("a\r\nb\r\n.\r\n"))), "a\r\nb\r\n");
  assert.equal(td.decode(stripTerminator(te.encode("a\n.\n"))), "a\n");
  assert.equal(td.decode(stripTerminator(te.encode("a\n.."))), "a\n..");
  assert.equal(td.decode(stripTerminator(te.encode(".\r\n"))), "");
});

test("mimeType for gopher/nex", () => {
  assert.equal(new SmolResponse("gopher://h/1", "gopher", "", "1", new Uint8Array()).mimeType, "text/gophermap");
  assert.equal(new SmolResponse("nex://h/a.txt", "nex", "", "", new Uint8Array()).mimeType, "text/plain");
  assert.equal(new SmolResponse("nex://h/", "nex", "", "", new Uint8Array()).mimeType, "text/nex");
  assert.equal(new SmolResponse("gemini://h/", "gemini", "51", "Not found", new Uint8Array()).mimeType, "");
});
