/**
 * Minimal TLS 1.2 client, used when a server refuses TLS 1.3 (some 9front, Go 1.x and
 * old embedded Gemini servers). ECDHE (P-256 / P-384) with RSA or ECDSA certificates,
 * AES-GCM only, all through WebCrypto. The ServerKeyExchange signature is checked
 * against the certificate's key, so TOFU pins mean the same thing as with TLS 1.3.
 */
import type { Conn } from "./socket.js";
import type { Identity } from "./identity.js";
import { SmolError, concat, te } from "./util.js";

const subtle = crypto.subtle;
const ab = (u: Uint8Array): ArrayBuffer => u.slice().buffer as ArrayBuffer;
const u16 = (n: number) => [n >> 8, n & 255];
const u24 = (n: number) => [n >> 16, (n >> 8) & 255, n & 255];
const vec8 = (b: Uint8Array | number[]) => concat([new Uint8Array([b.length]), Uint8Array.from(b)]);
const vec16 = (b: Uint8Array | number[]) => concat([new Uint8Array(u16(b.length)), Uint8Array.from(b)]);
const ext = (type: number, body: Uint8Array | number[]) => concat([new Uint8Array(u16(type)), vec16(body)]);

// cipher suite -> [hash, key length]
const SUITES: Record<number, ["SHA-256" | "SHA-384", number]> = {
  0xc02b: ["SHA-256", 16], // ECDHE_ECDSA_AES_128_GCM_SHA256
  0xc02f: ["SHA-256", 16], // ECDHE_RSA_AES_128_GCM_SHA256
  0xc02c: ["SHA-384", 32], // ECDHE_ECDSA_AES_256_GCM_SHA384
  0xc030: ["SHA-384", 32], // ECDHE_RSA_AES_256_GCM_SHA384
};
const GROUPS: Record<number, string> = { 0x0017: "P-256", 0x0018: "P-384" };
const SIGALGS = [0x0403, 0x0503, 0x0804, 0x0805, 0x0401, 0x0501, 0x0601];

const ALERTS: Record<number, string> = { 40: "handshake_failure", 42: "bad_certificate", 47: "illegal_parameter", 70: "protocol_version", 71: "insufficient_security", 80: "internal_error", 112: "unrecognized_name" };
const fail = (m: string) => new SmolError(`TLS 1.2: ${m}`, "protocol");

async function hmac(hash: string, key: Uint8Array, data: Uint8Array): Promise<Uint8Array> {
  const k = await subtle.importKey("raw", ab(key), { name: "HMAC", hash }, false, ["sign"]);
  return new Uint8Array(await subtle.sign("HMAC", k, ab(data)));
}
/** RFC 5246 P_hash PRF */
async function prf(hash: string, secret: Uint8Array, label: string, seed: Uint8Array, n: number): Promise<Uint8Array> {
  const s = concat([te.encode(label), seed]);
  const out: Uint8Array[] = [];
  let a = s;
  let got = 0;
  while (got < n) {
    a = await hmac(hash, secret, a);
    const p = await hmac(hash, secret, concat([a, s]));
    out.push(p);
    got += p.length;
  }
  return concat(out).slice(0, n);
}

// ---- just enough DER to find a certificate's SubjectPublicKeyInfo ----
function der(b: Uint8Array, o: number): { tag: number; start: number; end: number } {
  const tag = b[o];
  let l = b[o + 1];
  let p = o + 2;
  if (l & 0x80) {
    const k = l & 0x7f;
    l = 0;
    for (let i = 0; i < k; i++) l = l * 256 + b[p++];
  }
  return { tag, start: p, end: p + l };
}
function spkiOf(cert: Uint8Array): { spki: Uint8Array; kind: "rsa" | "ec"; curve?: string } {
  const c = der(cert, 0);
  const tbs = der(cert, c.start);
  let o = tbs.start;
  let n = der(cert, o);
  if (n.tag === 0xa0) o = n.end; // version
  for (let i = 0; i < 5; i++) o = der(cert, o).end; // serial, sigalg, issuer, validity, subject
  const s = der(cert, o);
  const spki = cert.slice(o, s.end);
  const alg = der(cert, s.start);
  const oid = der(cert, alg.start);
  const hex = [...cert.slice(oid.start, oid.end)].map((x) => x.toString(16).padStart(2, "0")).join("");
  if (hex === "2a864886f70d010101") return { spki, kind: "rsa" };
  if (hex === "2a8648ce3d0201") {
    const p = der(cert, oid.end);
    const ph = [...cert.slice(p.start, p.end)].map((x) => x.toString(16).padStart(2, "0")).join("");
    const curve = ph === "2a8648ce3d030107" ? "P-256" : ph === "2b81040022" ? "P-384" : ph === "2b81040023" ? "P-521" : undefined;
    return { spki, kind: "ec", curve };
  }
  throw fail("unsupported certificate key type");
}
/** ECDSA DER signature -> r||s */
function derToRaw(sig: Uint8Array, size: number): Uint8Array {
  const seq = der(sig, 0);
  const r = der(sig, seq.start);
  const s = der(sig, r.end);
  const out = new Uint8Array(size * 2);
  const put = (v: Uint8Array, at: number) => {
    let x = v;
    while (x.length > size && x[0] === 0) x = x.slice(1);
    out.set(x, at + size - x.length);
  };
  put(sig.slice(r.start, r.end), 0);
  put(sig.slice(s.start, s.end), size);
  return out;
}
async function verify(cert: Uint8Array, scheme: number, sig: Uint8Array, data: Uint8Array): Promise<boolean> {
  const k = spkiOf(cert);
  const hash = ({ 4: "SHA-256", 5: "SHA-384", 6: "SHA-512", 2: "SHA-1" } as Record<number, string>)[scheme >> 8];
  if (k.kind === "rsa") {
    if (scheme >= 0x0804 && scheme <= 0x0806) {
      const h = ["SHA-256", "SHA-384", "SHA-512"][scheme - 0x0804];
      const key = await subtle.importKey("spki", ab(k.spki), { name: "RSA-PSS", hash: h }, false, ["verify"]);
      return subtle.verify({ name: "RSA-PSS", saltLength: { "SHA-256": 32, "SHA-384": 48, "SHA-512": 64 }[h]! }, key, ab(sig), ab(data));
    }
    if ((scheme & 255) !== 1 || !hash) throw fail(`unsupported signature scheme ${scheme.toString(16)}`);
    const key = await subtle.importKey("spki", ab(k.spki), { name: "RSASSA-PKCS1-v1_5", hash }, false, ["verify"]);
    return subtle.verify("RSASSA-PKCS1-v1_5", key, ab(sig), ab(data));
  }
  if ((scheme & 255) !== 3 || !hash || !k.curve) throw fail(`unsupported signature scheme ${scheme.toString(16)}`);
  const key = await subtle.importKey("spki", ab(k.spki), { name: "ECDSA", namedCurve: k.curve }, false, ["verify"]);
  const size = k.curve === "P-256" ? 32 : k.curve === "P-384" ? 48 : 66;
  return subtle.verify({ name: "ECDSA", hash }, key, ab(derToRaw(sig, size)), ab(data));
}

export interface Tls12 {
  read(): Promise<Uint8Array | undefined>;
  write(data: Uint8Array): Promise<void>;
  userCert: Uint8Array;
}

/** Runs a TLS 1.2 handshake over conn. */
export async function startTls12(conn: Conn, host: string | undefined, identity?: Identity): Promise<Tls12> {
  // ---- record reader ----
  let inbuf: Uint8Array = new Uint8Array(0);
  let eof = false;
  const fill = async (n: number) => {
    while (inbuf.length < n) {
      const c = await conn.read();
      if (!c) {
        eof = true;
        return false;
      }
      inbuf = concat([inbuf, c]);
    }
    return true;
  };
  const readRecord = async (): Promise<{ type: number; body: Uint8Array } | undefined> => {
    if (!(await fill(5))) return undefined;
    const len = (inbuf[3] << 8) | inbuf[4];
    if (len > 18432) throw fail("record too long");
    if (!(await fill(5 + len))) throw fail("connection closed mid-record");
    const r = { type: inbuf[0], body: inbuf.slice(5, 5 + len) };
    inbuf = inbuf.slice(5 + len);
    return r;
  };
  const send = (type: number, body: Uint8Array) =>
    conn.write(concat([new Uint8Array([type, 3, 3, ...u16(body.length)]), body]));

  const transcript: Uint8Array[] = [];
  let hsbuf: Uint8Array = new Uint8Array(0);
  // decryption state, set after ChangeCipherSpec
  let rkey: CryptoKey | undefined;
  let riv: Uint8Array = new Uint8Array(0);
  let rseq = 0n;
  const seqBytes = (s: bigint) => {
    const b = new Uint8Array(8);
    new DataView(b.buffer).setBigUint64(0, s);
    return b;
  };
  const open = async (type: number, body: Uint8Array): Promise<Uint8Array> => {
    if (!rkey) return body;
    if (body.length < 24) throw fail("short encrypted record");
    const nonce = concat([riv, body.slice(0, 8)]);
    const ct = body.slice(8);
    const aad = concat([seqBytes(rseq++), new Uint8Array([type, 3, 3, ...u16(ct.length - 16)])]);
    try {
      return new Uint8Array(await subtle.decrypt({ name: "AES-GCM", iv: ab(nonce), additionalData: ab(aad) }, rkey, ab(ct)));
    } catch {
      throw fail("bad record MAC");
    }
  };
  const alert = (b: Uint8Array) => {
    const why = ALERTS[b[1]] ?? `alert ${b[1]}`;
    return b[1] === 0 ? undefined : fail(`server sent ${why}`);
  };
  let sawCCS = false;
  let pendingKeys: (() => Promise<void>) | undefined;
  /** next handshake message as [type, body, whole message] */
  const nextHs = async (): Promise<[number, Uint8Array, Uint8Array]> => {
    for (;;) {
      if (hsbuf.length >= 4) {
        const l = (hsbuf[1] << 16) | (hsbuf[2] << 8) | hsbuf[3];
        if (hsbuf.length >= 4 + l) {
          const whole = hsbuf.slice(0, 4 + l);
          hsbuf = hsbuf.slice(4 + l);
          return [whole[0], whole.slice(4), whole];
        }
      }
      const r = await readRecord();
      if (!r) throw fail("connection closed during handshake");
      const body = await open(r.type, r.body);
      if (r.type === 21) {
        const e = alert(body);
        throw e ?? fail("closed during handshake");
      }
      if (r.type === 20) {
        sawCCS = true;
        await pendingKeys?.();
        continue;
      }
      if (r.type !== 22) throw fail(`unexpected record ${r.type}`);
      hsbuf = concat([hsbuf, body]);
    }
  };

  // ---- ClientHello ----
  const crandom = crypto.getRandomValues(new Uint8Array(32));
  const suites = [0xc02f, 0xc02b, 0xc030, 0xc02c].flatMap(u16);
  const exts = [
    ...(host ? [ext(0, vec16([0, ...vec16(te.encode(host))]))] : []),
    ext(0x000a, vec16([...u16(0x17), ...u16(0x18)])),
    ext(0x000b, vec8([0])),
    ext(0x000d, vec16(SIGALGS.flatMap(u16))),
    ext(0xff01, [0]),
  ];
  const chBody = concat([new Uint8Array([3, 3]), crandom, vec8([]), vec16(suites), vec8([0]), vec16(concat(exts))]);
  const ch = concat([new Uint8Array([1, ...u24(chBody.length)]), chBody]);
  transcript.push(ch);
  await send(22, ch);

  // ---- ServerHello .. ServerHelloDone ----
  let [t, b, w] = await nextHs();
  if (t !== 2) throw fail("expected ServerHello");
  transcript.push(w);
  if (b[0] !== 3 || b[1] !== 3) throw fail("server did not pick TLS 1.2");
  const srandom = b.slice(2, 34);
  const sidLen = b[34];
  const suite = (b[35 + sidLen] << 8) | b[36 + sidLen];
  const params = SUITES[suite];
  if (!params) throw fail(`server picked unsupported cipher ${suite.toString(16)}`);
  const [hash, keyLen] = params;

  [t, b, w] = await nextHs();
  if (t !== 11) throw fail("expected Certificate");
  transcript.push(w);
  const certLen = (b[3] << 16) | (b[4] << 8) | b[5];
  const userCert = b.slice(6, 6 + certLen);
  if (!userCert.length) throw fail("server sent no certificate");

  [t, b, w] = await nextHs();
  if (t !== 12) throw fail("expected ServerKeyExchange (ECDHE)");
  transcript.push(w);
  if (b[0] !== 3) throw fail("unsupported curve type");
  const group = (b[1] << 8) | b[2];
  const curve = GROUPS[group];
  if (!curve) throw fail(`unsupported group ${group}`);
  const pubLen = b[3];
  const spub = b.slice(4, 4 + pubLen);
  const pend = 4 + pubLen;
  const scheme = (b[pend] << 8) | b[pend + 1];
  const sigLen = (b[pend + 2] << 8) | b[pend + 3];
  const sig = b.slice(pend + 4, pend + 4 + sigLen);
  if (!(await verify(userCert, scheme, sig, concat([crandom, srandom, b.slice(0, pend)])))) {
    throw fail("server key exchange signature does not match its certificate");
  }

  let certReq: Uint8Array | undefined;
  for (;;) {
    [t, b, w] = await nextHs();
    transcript.push(w);
    if (t === 13) certReq = b;
    else if (t === 14) break;
    else throw fail(`unexpected handshake message ${t}`);
  }

  // ---- client flight ----
  const kp = (await subtle.generateKey({ name: "ECDH", namedCurve: curve }, true, ["deriveBits"])) as CryptoKeyPair;
  const cpub = new Uint8Array(await subtle.exportKey("raw", kp.publicKey));
  const sk = await subtle.importKey("raw", ab(spub), { name: "ECDH", namedCurve: curve }, false, []);
  const pms = new Uint8Array(await subtle.deriveBits({ name: "ECDH", public: sk }, kp.privateKey, curve === "P-256" ? 256 : 384));

  const hs = (type: number, body: Uint8Array) => {
    const m = concat([new Uint8Array([type, ...u24(body.length)]), body]);
    transcript.push(m);
    return m;
  };
  const flight: Uint8Array[] = [];
  let signer: Identity | undefined;
  if (certReq) {
    // offer our certificate only when the server accepts its signature scheme
    const n = certReq[0];
    const algs = certReq.slice(1 + n + 2, 1 + n + 2 + ((certReq[1 + n] << 8) | certReq[2 + n]));
    const ok = identity && [...Array(algs.length / 2).keys()].some((i) => ((algs[2 * i] << 8) | algs[2 * i + 1]) === identity.scheme);
    signer = ok ? identity : undefined;
    const list = signer ? concat([new Uint8Array(u24(signer.der.length)), signer.der]) : new Uint8Array(0);
    flight.push(hs(11, concat([new Uint8Array(u24(list.length)), list])));
  }
  flight.push(hs(16, vec8(cpub)));
  if (signer) {
    const s = await signer.sign(concat(transcript));
    flight.push(hs(15, concat([new Uint8Array(u16(signer.scheme)), vec16(s)])));
  }

  const master = await prf(hash, pms, "master secret", concat([crandom, srandom]), 48);
  const kb = await prf(hash, master, "key expansion", concat([srandom, crandom]), 2 * keyLen + 8);
  const aes = (k: Uint8Array, use: KeyUsage) => subtle.importKey("raw", ab(k), "AES-GCM", false, [use]);
  const wkey = await aes(kb.slice(0, keyLen), "encrypt");
  const serverKey = kb.slice(keyLen, 2 * keyLen);
  const wiv = kb.slice(2 * keyLen, 2 * keyLen + 4);
  const serverIv = kb.slice(2 * keyLen + 4, 2 * keyLen + 8);
  let wseq = 0n;
  const seal = async (type: number, data: Uint8Array) => {
    const explicit = seqBytes(wseq);
    const aad = concat([seqBytes(wseq++), new Uint8Array([type, 3, 3, ...u16(data.length)])]);
    const ct = new Uint8Array(await subtle.encrypt({ name: "AES-GCM", iv: ab(concat([wiv, explicit])), additionalData: ab(aad) }, wkey, ab(data)));
    return concat([explicit, ct]);
  };
  const thash = async () => new Uint8Array(await subtle.digest(hash, ab(concat(transcript))));

  await send(22, concat(flight));
  await send(20, new Uint8Array([1]));
  const cfin = hs(20, await prf(hash, master, "client finished", await thash(), 12));
  await send(22, await seal(22, cfin));

  // ---- server ChangeCipherSpec + Finished ----
  const expect = await prf(hash, master, "server finished", await thash(), 12);
  pendingKeys = async () => {
    rkey = await aes(serverKey, "decrypt");
    riv = serverIv;
  };
  [t, b] = await nextHs();
  if (!sawCCS || t !== 20) throw fail("expected server Finished");
  if (b.length !== 12 || b.some((x, i) => x !== expect[i])) throw fail("server Finished does not verify");

  return {
    userCert,
    async write(data) {
      for (let o = 0; o < data.length; o += 16384) await send(23, await seal(23, data.slice(o, o + 16384)));
    },
    async read() {
      for (;;) {
        if (eof) return undefined;
        const r = await readRecord();
        if (!r) return undefined;
        const body = await open(r.type, r.body);
        if (r.type === 23) {
          if (body.length) return body;
          continue;
        }
        if (r.type === 21) {
          const e = alert(body);
          if (e) throw e;
          eof = true;
          return undefined;
        }
        if (r.type === 22) continue; // HelloRequest etc.: ignore
        throw fail(`unexpected record ${r.type}`);
      }
    },
  };
}
