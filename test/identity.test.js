import { test } from "node:test";
import assert from "node:assert/strict";
import { generateKeyPairSync, createPublicKey, verify } from "node:crypto";
import { identity } from "../dist/index.js";

const fakeCert = "-----BEGIN CERTIFICATE-----\nAAEC\n-----END CERTIFICATE-----\n";
const cases = [
  ["ec p256 pkcs8", "ec", { namedCurve: "P-256" }, { type: "pkcs8", format: "pem" }, 0x0403],
  ["ec p256 sec1", "ec", { namedCurve: "P-256" }, { type: "sec1", format: "pem" }, 0x0403],
  ["ec p384 sec1", "ec", { namedCurve: "P-384" }, { type: "sec1", format: "pem" }, 0x0503],
  ["rsa pkcs1", "rsa", { modulusLength: 2048 }, { type: "pkcs1", format: "pem" }, 0x0804],
  ["rsa pkcs8", "rsa", { modulusLength: 2048 }, { type: "pkcs8", format: "pem" }, 0x0804],
  ["ed25519", "ed25519", {}, { type: "pkcs8", format: "pem" }, 0x0807],
];

for (const [name, type, opts, enc, scheme] of cases) {
  test(`identity: ${name}`, async () => {
    const { privateKey, publicKey } = generateKeyPairSync(type, { ...opts, privateKeyEncoding: enc, publicKeyEncoding: { type: "spki", format: "pem" } });
    const id = await identity({ cert: fakeCert, key: privateKey });
    assert.equal(id.scheme, scheme);
    assert.deepEqual([...id.der], [0, 1, 2]);
    const msg = new TextEncoder().encode("hello");
    const sig = await id.sign(msg);
    const pub = createPublicKey(publicKey);
    let ok;
    if (type === "ec") ok = verify(scheme === 0x0503 ? "sha384" : "sha256", msg, { key: pub, dsaEncoding: "der" }, sig);
    else if (type === "rsa") ok = verify("sha256", msg, { key: pub, padding: 6, saltLength: 32 }, sig);
    else ok = verify(null, msg, pub, sig);
    assert.ok(ok, "signature verifies");
  });
}
