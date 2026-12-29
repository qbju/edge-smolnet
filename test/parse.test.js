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
  assert.deepEqual(parseGopherUrl("gopher://h:7070/7/v2/vs%09cats"), { host: "h", port: 7070, type: "7", selector: "/v2/vs", query: "cats" });
  assert.equal(parseGopherUrl("gopher://h").type, "1");
});

test("parseGopherMenu", () => {
  const m = parseGopherMenu("1Docs\t/docs\tex.org\t70\r\niinfo\t\terror.host\t1\r\nhWeb\tURL:https://x\tex.org\t70\r\n.\r\n");
  assert.equal(m[0].url, "gopher://ex.org/1/docs");
  assert.equal(m[1].url, undefined);
  assert.equal(m[2].url, "https://x");
});
