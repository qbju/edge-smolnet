/**
 * Client certificates ("identities") for Gemini, Titan, Scroll and Misfin.
 * Keys: PKCS#8 ("PRIVATE KEY"), SEC1 ("EC PRIVATE KEY") or PKCS#1 ("RSA PRIVATE KEY"), unencrypted.
 * Algorithms: ECDSA P-256 / P-384, RSA (signs with RSA-PSS), Ed25519 (where the runtime's WebCrypto has it).
 */
export interface Identity {
  /** Leaf certificate, DER. */
  der: Uint8Array;
  /** TLS 1.3 SignatureScheme used for CertificateVerify. */
  scheme: number;
  sign(data: Uint8Array): Promise<Uint8Array>;
}

export interface IdentityInput {
  /** PEM text holding the certificate and the key (as many Misfin/Lagrange exports do), or the certificate only. */
  cert: string;
  /** PEM private key, when it is not inside `cert`. */
  key?: string;
}

function pemBlocks(text: string): { label: string; der: Uint8Array }[] {
  const out: { label: string; der: Uint8Array }[] = [];
  const re = /-----BEGIN ([A-Z0-9 ]+)-----([\s\S]*?)-----END \1-----/g;
  for (let m; (m = re.exec(text)); ) {
    const b = atob(m[2].replace(/\s+/g, ""));
    const der = new Uint8Array(b.length);
    for (let i = 0; i < b.length; i++) der[i] = b.charCodeAt(i);
    out.push({ label: m[1], der });
  }
  return out;
}

// --- tiny DER helpers ---
function len(n: number): number[] {
  if (n < 128) return [n];
  const b: number[] = [];
  while (n) {
    b.unshift(n & 255);
    n >>= 8;
  }
  return [0x80 | b.length, ...b];
}
const tlv = (tag: number, ...parts: (Uint8Array | number[])[]) => {
  const body = cat(...parts);
  return cat([tag], len(body.length), body);
};
function cat(...parts: (Uint8Array | number[])[]): Uint8Array {
  const n = parts.reduce((a, p) => a + p.length, 0);
  const out = new Uint8Array(n);
  let o = 0;
  for (const p of parts) {
    out.set(p, o);
    o += p.length;
  }
  return out;
}
interface Node {
  tag: number;
  start: number;
  end: number;
  data: Uint8Array;
}
function read(d: Uint8Array, i: number): Node {
  const tag = d[i];
  let l = d[i + 1];
  let p = i + 2;
  if (l & 0x80) {
    const k = l & 0x7f;
    l = 0;
    for (let j = 0; j < k; j++) l = l * 256 + d[p + j];
    p += k;
  }
  return { tag, start: i, end: p + l, data: d.subarray(p, p + l) };
}
function children(d: Uint8Array): Node[] {
  const out: Node[] = [];
  for (let i = 0; i < d.length; ) {
    const n = read(d, i);
    out.push(n);
    i = n.end;
  }
  return out;
}
function oid(b: Uint8Array): string {
  const parts = [Math.floor(b[0] / 40), b[0] % 40];
  let v = 0;
  for (let i = 1; i < b.length; i++) {
    v = v * 128 + (b[i] & 0x7f);
    if (!(b[i] & 0x80)) {
      parts.push(v);
      v = 0;
    }
  }
  return parts.join(".");
}

const OID = {
  ec: "1.2.840.10045.2.1",
  rsa: "1.2.840.113549.1.1.1",
  ed25519: "1.3.101.112",
  p256: "1.2.840.10045.3.1.7",
  p384: "1.3.132.0.34",
};
const OID_BYTES: Record<string, number[]> = {
  [OID.ec]: [0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01],
  [OID.rsa]: [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01],
  [OID.p256]: [0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07],
  [OID.p384]: [0x2b, 0x81, 0x04, 0x00, 0x22],
};

/** Normalises any supported key block to PKCS#8 and reports its algorithm. */
function toPkcs8(label: string, der: Uint8Array): { pkcs8: Uint8Array; alg: string; curve?: string } {
  if (label === "PRIVATE KEY") {
    const [, algId] = children(read(der, 0).data);
    const ids = children(algId.data);
    const alg = oid(ids[0].data);
    const curve = alg === OID.ec && ids[1]?.tag === 6 ? oid(ids[1].data) : undefined;
    if (alg === OID.ec && !curve) {
      // curve is inside the SEC1 structure's [0] parameters
      const sec1 = children(read(der, 0).data)[2].data;
      const p = children(read(sec1, 0).data).find((n) => n.tag === 0xa0);
      return { pkcs8: der, alg, curve: p ? oid(read(p.data, 0).data) : undefined };
    }
    return { pkcs8: der, alg, curve };
  }
  if (label === "EC PRIVATE KEY") {
    const p = children(read(der, 0).data).find((n) => n.tag === 0xa0);
    if (!p) throw new TypeError("EC key without curve parameters");
    const curve = oid(read(p.data, 0).data);
    const algId = tlv(0x30, tlv(0x06, OID_BYTES[OID.ec]), tlv(0x06, OID_BYTES[curve] ?? []));
    return { pkcs8: tlv(0x30, [2, 1, 0], algId, tlv(0x04, der)), alg: OID.ec, curve };
  }
  if (label === "RSA PRIVATE KEY") {
    const algId = tlv(0x30, tlv(0x06, OID_BYTES[OID.rsa]), [5, 0]);
    return { pkcs8: tlv(0x30, [2, 1, 0], algId, tlv(0x04, der)), alg: OID.rsa };
  }
  throw new TypeError(`unsupported key type: ${label}`);
}

/** ECDSA raw r||s → DER Ecdsa-Sig-Value, as TLS wants. */
function rawToDer(raw: Uint8Array): Uint8Array {
  const half = raw.length / 2;
  const int = (b: Uint8Array) => {
    let i = 0;
    while (i < b.length - 1 && b[i] === 0) i++;
    b = b.subarray(i);
    return tlv(0x02, b[0] & 0x80 ? cat([0], b) : b);
  };
  return tlv(0x30, int(raw.subarray(0, half)), int(raw.subarray(half)));
}

const buf = (u: Uint8Array) => u as Uint8Array<ArrayBuffer>;

/** Builds an identity from PEM text. */
export async function identity(input: IdentityInput | string): Promise<Identity> {
  const { cert, key } = typeof input === "string" ? { cert: input, key: undefined } : input;
  const blocks = pemBlocks(cert + "\n" + (key ?? ""));
  const c = blocks.find((b) => b.label === "CERTIFICATE");
  const k = blocks.find((b) => /PRIVATE KEY$/.test(b.label));
  if (!c) throw new TypeError("no CERTIFICATE block");
  if (!k) throw new TypeError("no PRIVATE KEY block");
  if (k.label.includes("ENCRYPTED")) throw new TypeError("encrypted private keys are not supported");
  const { pkcs8, alg, curve } = toPkcs8(k.label, k.der);
  const subtle = crypto.subtle;
  if (alg === OID.ec) {
    const p384 = curve === OID.p384;
    const namedCurve = p384 ? "P-384" : "P-256";
    const hash = p384 ? "SHA-384" : "SHA-256";
    const ck = await subtle.importKey("pkcs8", buf(pkcs8), { name: "ECDSA", namedCurve }, false, ["sign"]);
    return {
      der: c.der,
      scheme: p384 ? 0x0503 : 0x0403,
      sign: async (d) => rawToDer(new Uint8Array(await subtle.sign({ name: "ECDSA", hash }, ck, buf(d)))),
    };
  }
  if (alg === OID.rsa) {
    const ck = await subtle.importKey("pkcs8", buf(pkcs8), { name: "RSA-PSS", hash: "SHA-256" }, false, ["sign"]);
    return {
      der: c.der,
      scheme: 0x0804,
      sign: async (d) => new Uint8Array(await subtle.sign({ name: "RSA-PSS", saltLength: 32 }, ck, buf(d))),
    };
  }
  if (alg === OID.ed25519) {
    const ck = await subtle.importKey("pkcs8", buf(pkcs8), { name: "Ed25519" }, false, ["sign"]);
    return { der: c.der, scheme: 0x0807, sign: async (d) => new Uint8Array(await subtle.sign("Ed25519", ck, buf(d))) };
  }
  throw new TypeError(`unsupported key algorithm ${alg}`);
}
