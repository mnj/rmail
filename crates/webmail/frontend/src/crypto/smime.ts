// S/MIME (RFC 8551) with node-forge, loaded only when needed: PKCS#12
// import, signatures, and enveloped data (RSA key transport, AES-256-CBC
// content). ECDSA, which node-forge does not know, is checked by the browser.
// Certificates are not checked against trusted roots here; the reader shows
// who a certificate names and who issued it.

import { isAddress } from '../mail/sender';
import { binaryToBytes, bytesToBinary } from './mime';

type Forge = typeof import('node-forge');
let loaded: Promise<Forge> | null = null;
const load = () => (loaded ??= import('node-forge').then((m) => (m as unknown as { default: Forge }).default ?? (m as unknown as Forge)));

type Asn1 = import('node-forge').asn1.Asn1;
type Certificate = import('node-forge').pki.Certificate;
const parts = (node: Asn1 | undefined): Asn1[] => (Array.isArray(node?.value) ? node.value : []);

function attribute(entity: Certificate['subject'], short: string): string {
  const field = entity.getField(short);
  return field ? String(field.value) : '';
}

/** `from` and `expires` in seconds; `encrypts` is whether anything can be encrypted to it here. */
export type CertInfo = { id: string; label: string; emails: string[]; issuer: string; from: number; expires: number; encrypts: boolean; pem: string };

/** A certificate as it came; `spki` is its public key, when that is not an RSA one. */
type Read = { cert: Certificate; der: string; spki?: Asn1 };

/**
 * A certificate with any kind of key. node-forge reads none but those with an
 * RSA key, so for the others it is given a key of no use to read the rest.
 */
function readCertificate(forge: Forge, node: Asn1): Read {
  const der = forge.asn1.toDer(node).getBytes();
  const [tbs, ...rest] = parts(node);
  const fields = parts(tbs);
  // The version in front is optional.
  const at = fields[0]?.tagClass === forge.asn1.Class.CONTEXT_SPECIFIC ? 6 : 5;
  const spki = fields[at];
  const kind = parts(parts(spki)[0])[0]?.value;
  if (typeof kind !== 'string' || forge.asn1.derToOid(kind) === forge.pki.oids.rsaEncryption) return { cert: forge.pki.certificateFromAsn1(node), der };
  const three = new forge.jsbn.BigInteger('3');
  const none = forge.asn1.fromDer(forge.asn1.toDer(forge.pki.publicKeyToAsn1(forge.pki.setRsaPublicKey(three, three))));
  return { cert: forge.pki.certificateFromAsn1({ ...node, value: [{ ...tbs, value: fields.map((one, index) => (index === at ? none : one)) }, ...rest] }), der, spki };
}

async function certInfo({ cert, der, spki }: Read): Promise<CertInfo> {
  const forge = await load();
  const md = forge.md.sha256.create();
  md.update(der);
  const emails = new Set<string>();
  const san = cert.getExtension('subjectAltName') as { altNames?: { type: number; value: string }[] } | null;
  for (const name of san?.altNames ?? []) if (name.type === 1) emails.add(name.value.toLowerCase());
  const subjectEmail = attribute(cert.subject, 'E') || (cert.subject.getField({ name: 'emailAddress' })?.value as string | undefined) || '';
  if (subjectEmail) emails.add(subjectEmail.toLowerCase());
  const cn = attribute(cert.subject, 'CN');
  // Many people have one certificate to sign and another one to encrypt with.
  const usage = cert.getExtension('keyUsage') as { keyEncipherment?: boolean } | null;
  return {
    id: md.digest().toHex().toUpperCase(),
    label: cn || [...emails][0] || 'Certificate',
    emails: [...emails].filter(isAddress),
    issuer: attribute(cert.issuer, 'CN') || attribute(cert.issuer, 'O'),
    from: Math.floor(cert.validity.notBefore.getTime() / 1000),
    expires: Math.floor(cert.validity.notAfter.getTime() / 1000),
    encrypts: !spki && (!usage || Boolean(usage.keyEncipherment)),
    pem: forge.pem.encode({ type: 'CERTIFICATE', body: der }),
  };
}

export async function describeCertificate(pem: string): Promise<CertInfo> {
  const forge = await load();
  let blocks: ReturnType<Forge['pem']['decode']> = [];
  try { blocks = forge.pem.decode(pem); } catch { /* it has none */ }
  const found = blocks.find((one) => /^(X509 |TRUSTED )?CERTIFICATE$/.test(one.type));
  if (!found) throw new Error('This is not a certificate.');
  try {
    return await certInfo(readCertificate(forge, forge.asn1.fromDer(found.body)));
  } catch { throw new Error('This certificate cannot be read.'); }
}

/** Why nothing can be encrypted to a certificate at the moment, if so. */
export function encryptionProblem({ from, expires, encrypts }: CertInfo, now = Date.now() / 1000): string | null {
  return now > expires ? 'has expired' : now < from ? 'is not valid yet' : encrypts ? null : 'cannot be used to encrypt';
}

export type Unlocked = { key: import('node-forge').pki.rsa.PrivateKey; cert: import('node-forge').pki.Certificate; chain: import('node-forge').pki.Certificate[] };

/** Open a PKCS#12 file (base64) with its password. */
export async function unlock(base64: string, password: string): Promise<Unlocked> {
  const forge = await load();
  let p12: import('node-forge').pkcs12.Pkcs12Pfx;
  try {
    p12 = forge.pkcs12.pkcs12FromAsn1(forge.asn1.fromDer(atob(base64)), password);
  } catch { throw new Error('The password is wrong, or the file cannot be read.'); }
  const keyBag = (p12.getBags({ bagType: forge.pki.oids.pkcs8ShroudedKeyBag })[forge.pki.oids.pkcs8ShroudedKeyBag] ?? [])[0]
    ?? (p12.getBags({ bagType: forge.pki.oids.keyBag })[forge.pki.oids.keyBag] ?? [])[0];
  const certs = (p12.getBags({ bagType: forge.pki.oids.certBag })[forge.pki.oids.certBag] ?? [])
    .map((bag) => bag.cert)
    .filter((cert): cert is import('node-forge').pki.Certificate => Boolean(cert));
  const key = keyBag?.key as import('node-forge').pki.rsa.PrivateKey | undefined;
  if (!key) throw new Error('The file has no private key (or an unsupported, non-RSA one).');
  // The user's own certificate is the one for this key.
  const cert = certs.find((c) => (c.publicKey as import('node-forge').pki.rsa.PublicKey).n?.equals(key.n)) ?? certs[0];
  if (!cert) throw new Error('The file has no certificate.');
  return { key, cert, chain: certs.filter((c) => c !== cert) };
}

/** A PKCS#12 file checked against its password, and locked with `passphrase` for keeping. */
export async function importP12(base64: string, password: string, passphrase: string) {
  const forge = await load();
  const unlocked = await unlock(base64, password);
  const asn1 = forge.pkcs12.toPkcs12Asn1(unlocked.key, [unlocked.cert, ...unlocked.chain], passphrase, { algorithm: 'aes256' });
  return { data: btoa(forge.asn1.toDer(asn1).getBytes()), info: await ownCertificate(unlocked) };
}

export async function ownCertificate(unlocked: Unlocked): Promise<CertInfo> {
  const forge = await load();
  return certInfo({ cert: unlocked.cert, der: forge.asn1.toDer(forge.pki.certificateToAsn1(unlocked.cert)).getBytes() });
}

/** A detached CMS signature (DER, binary string) over `inner`. */
export async function sign(inner: string, signer: Unlocked): Promise<string> {
  const forge = await load();
  const p7 = forge.pkcs7.createSignedData();
  p7.content = forge.util.createBuffer(inner);
  p7.addCertificate(signer.cert);
  for (const cert of signer.chain) p7.addCertificate(cert);
  p7.addSigner({
    key: signer.key,
    certificate: signer.cert,
    digestAlgorithm: forge.pki.oids.sha256,
    authenticatedAttributes: [
      { type: forge.pki.oids.contentType, value: forge.pki.oids.data },
      { type: forge.pki.oids.messageDigest },
      { type: forge.pki.oids.signingTime, value: new Date() as unknown as string },
    ],
  });
  p7.sign({ detached: true });
  return forge.asn1.toDer(p7.toAsn1()).getBytes();
}

/** What there is to say about one signature: `reason` why it does not count or cannot be checked, when that is not for what was signed; `note` is anything else about it. */
export type Verdict = { status: 'valid' | 'invalid' | 'unchecked'; signer: string | null; emails: string[]; issuer: string; certificate: string | null; key?: string; reason?: string; note?: string };

const DIGESTS: Record<string, 'sha1' | 'sha256' | 'sha384' | 'sha512'> = {
  '1.3.14.3.2.26': 'sha1',
  '2.16.840.1.101.3.4.2.1': 'sha256',
  '2.16.840.1.101.3.4.2.2': 'sha384',
  '2.16.840.1.101.3.4.2.3': 'sha512',
};
type Digest = (typeof DIGESTS)[string];
/** MD2, MD4 and MD5, alone or with RSA: anybody can make two texts with the same one. */
const BROKEN = /^1\.2\.840\.113549\.(2\.[245]|1\.1\.[234])$/;
/** RSA with PKCS#1 v1.5, alone or with the digest in its name. */
const RSA: Record<string, Digest | null> = {
  '1.2.840.113549.1.1.1': null,
  '1.2.840.113549.1.1.5': 'sha1',
  '1.2.840.113549.1.1.11': 'sha256',
  '1.2.840.113549.1.1.12': 'sha384',
  '1.2.840.113549.1.1.13': 'sha512',
};
/** ECDSA, and the digest that goes with it. */
const ECDSA: Record<string, Digest> = {
  '1.2.840.10045.4.1': 'sha1',
  '1.2.840.10045.4.3.2': 'sha256',
  '1.2.840.10045.4.3.3': 'sha384',
  '1.2.840.10045.4.3.4': 'sha512',
};
const WEB_DIGESTS = { sha1: 'SHA-1', sha256: 'SHA-256', sha384: 'SHA-384', sha512: 'SHA-512' } as const;
/** The curves browsers know, with the length of a number on them. */
const CURVES: Record<string, { name: string; size: number }> = {
  '1.2.840.10045.3.1.7': { name: 'P-256', size: 32 },
  '1.3.132.0.34': { name: 'P-384', size: 48 },
  '1.3.132.0.35': { name: 'P-521', size: 66 },
};
const EC_KEY = '1.2.840.10045.2.1';
/** People sign one after another, but not so many. */
const MAX_SIGNERS = 10;
/** Larger RSA keys take too long, and nobody has one. */
const MAX_RSA_BITS = 16_384;

/** Whether CMS data (DER or BER) is signed rather than encrypted: a message does not always say. */
export const isSigned = (der: string) => der.slice(0, 32).includes('\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x07\x02');

/** Why a signature cannot be checked. Whatever else is thrown meanwhile means that it is not built as it should be. */
class Unchecked extends Error {}
const MALFORMED = 'it is not built as it should be';
const UNKNOWN = 'the method is not known here';

function must(right: unknown): asserts right {
  if (!right) throw new Unchecked(MALFORMED);
}

type Algorithm = { oid: string; plain: boolean };
type Signer = { sid: Asn1; digest: Algorithm; attributes: Asn1[] | null; algorithm: Algorithm; signature: string };
type SignedData = { content: string | null; certificates: Asn1[]; signers: Signer[] };

/**
 * CMS SignedData (RFC 5652, section 5), and nothing but what is defined
 * there. node-forge has a reader of its own, but that loses the content that
 * is inside, refuses certificates without an RSA key and signers named by
 * the identifier of their key, and does not mind what is left over.
 */
function signedData(forge: Forge, der: string): SignedData {
  const { asn1, pki } = forge;
  const { UNIVERSAL, CONTEXT_SPECIFIC } = asn1.Class;
  const { SEQUENCE, SET, INTEGER, OID, OCTETSTRING, NULL } = asn1.Type;
  const is = (node: Asn1 | undefined, type: number, tagClass = UNIVERSAL) => node?.type === type && node.tagClass === tagClass;
  /** What is in an element that has others in it. */
  const inside = (node: Asn1 | undefined, type: number, tagClass?: import('node-forge').asn1.Class) => {
    must(is(node, type, tagClass) && Array.isArray(node!.value));
    return node!.value as Asn1[];
  };
  const oid = (node: Asn1 | undefined) => {
    must(is(node, OID) && typeof node!.value === 'string');
    return asn1.derToOid(node!.value as string);
  };
  /** An OCTET STRING, which in BER can be in pieces, and those in pieces again. */
  const pieces = (node: Asn1 | undefined, out: string[]): string[] => {
    must(is(node, OCTETSTRING));
    if (typeof node!.value === 'string') out.push(node!.value);
    else for (const piece of node!.value) pieces(piece, out);
    return out;
  };
  const octets = (node: Asn1 | undefined) => pieces(node, []).join('');
  const algorithm = (node: Asn1 | undefined): Algorithm => {
    const [name, parameters, ...more] = inside(node, SEQUENCE);
    must(!more.length);
    return { oid: oid(name), plain: !parameters || (is(parameters, NULL) && !parameters.value.length) };
  };

  const input = forge.util.createBuffer(der);
  const info = inside(asn1.fromDer(input, { strict: true, parseAllBytes: false, decodeBitStrings: true } as never), SEQUENCE);
  // Line breaks and padding can follow, as mail is made of lines.
  must(/^[\0\s=]*$/.test(input.getBytes()));
  must(info.length === 2 && oid(info[0]) === pki.oids.signedData);
  const wrapped = inside(info[1], 0, CONTEXT_SPECIFIC);
  must(wrapped.length === 1);
  const fields = [...inside(wrapped[0], SEQUENCE)];
  must(is(fields.shift(), INTEGER));
  const digests = inside(fields.shift(), SET).map((one) => algorithm(one).oid);
  const [contentType, content, ...more] = inside(fields.shift(), SEQUENCE);
  must(!more.length);
  if (oid(contentType) !== pki.oids.data) throw new Unchecked('what was signed is not a message');
  let carried: string | null = null;
  if (content) {
    const [text, ...others] = inside(content, 0, CONTEXT_SPECIFIC);
    must(!others.length);
    carried = octets(text);
  }
  const certificates = is(fields[0], 0, CONTEXT_SPECIFIC) ? inside(fields.shift(), 0, CONTEXT_SPECIFIC) : [];
  if (is(fields[0], 1, CONTEXT_SPECIFIC)) inside(fields.shift(), 1, CONTEXT_SPECIFIC);
  const infos = inside(fields.shift(), SET);
  must(!fields.length);
  if (infos.length > MAX_SIGNERS) throw new Unchecked('too many people signed it');
  const signers = infos.map((one): Signer => {
    const rest = [...inside(one, SEQUENCE)];
    must(is(rest.shift(), INTEGER));
    const sid = rest.shift()!;
    const digest = algorithm(rest.shift());
    must(digests.includes(digest.oid));
    const attributes = is(rest[0], 0, CONTEXT_SPECIFIC) ? inside(rest.shift(), 0, CONTEXT_SPECIFIC) : null;
    const made = algorithm(rest.shift());
    const signature = octets(rest.shift());
    if (is(rest[0], 1, CONTEXT_SPECIFIC)) inside(rest.shift(), 1, CONTEXT_SPECIFIC);
    must(!rest.length);
    return { sid, digest, attributes, algorithm: made, signature };
  });
  return { content: carried, certificates, signers };
}

/** The one value of the one attribute with this name, as each of them has to be there exactly once. */
function attributeValue(forge: Forge, attributes: Asn1[], wanted: string, type: number): string {
  const { Class, Type, derToOid } = forge.asn1;
  const found = attributes.filter((one) => {
    const [name, values, ...more] = parts(one);
    must(one.type === Type.SEQUENCE && one.tagClass === Class.UNIVERSAL && name?.type === Type.OID && typeof name.value === 'string');
    must(values?.type === Type.SET && values.tagClass === Class.UNIVERSAL && !more.length);
    return derToOid(name.value) === wanted;
  });
  must(found.length === 1);
  const [value, ...others] = parts(parts(found[0])[1]);
  must(value?.type === type && value.tagClass === Class.UNIVERSAL && typeof value.value === 'string' && !others.length);
  return value.value;
}

/** The certificate that a signer is named by: the issuer and serial number of it, or the identifier of its key. Never another one, even when it is the only one. */
function signersCertificate(forge: Forge, sid: Asn1, certificates: Asn1[]): Read {
  const { Class, Type } = forge.asn1;
  const der = (node: Asn1) => forge.asn1.toDer(node).getBytes();
  let named: (one: Asn1) => boolean;
  if (sid.type === Type.SEQUENCE && sid.tagClass === Class.UNIVERSAL) {
    const [issuer, serial, ...more] = parts(sid);
    must(issuer && serial?.type === Type.INTEGER && typeof serial.value === 'string' && !more.length);
    const wanted = der(issuer);
    named = (one) => {
      const fields = parts(parts(one)[0]);
      const at = fields[0]?.tagClass === Class.CONTEXT_SPECIFIC ? 1 : 0;
      return fields[at]?.value === serial.value && fields[at + 2] !== undefined && der(fields[at + 2]) === wanted;
    };
  } else {
    must(sid.type === 0 && sid.tagClass === Class.CONTEXT_SPECIFIC && typeof sid.value === 'string' && sid.value);
    const wanted = forge.util.bytesToHex(sid.value);
    // One that cannot be read may be anything, such as an authority's.
    named = (one) => {
      try {
        return (readCertificate(forge, one).cert.getExtension('subjectKeyIdentifier') as { subjectKeyIdentifier?: string } | null)?.subjectKeyIdentifier === wanted;
      } catch { return false; }
    };
  }
  const found = new Map(certificates.filter((one) => one.tagClass === Class.UNIVERSAL && named(one)).map((one) => [der(one), one]));
  if (!found.size) throw new Unchecked('the signer’s certificate is not in the message');
  must(found.size === 1);
  return readCertificate(forge, [...found.values()][0]);
}

/** A digest, by the browser where it can: large messages would keep the page waiting. */
async function hashed(forge: Forge, name: Digest, data: string): Promise<string> {
  if (globalThis.crypto?.subtle) return bytesToBinary(new Uint8Array(await crypto.subtle.digest(WEB_DIGESTS[name], binaryToBytes(data) as BufferSource)));
  const md = forge.md[name].create();
  md.update(data);
  return md.digest().getBytes();
}

/** The SHA-256 of `data` in hexadecimal digits. */
export async function sha256(data: string): Promise<string> {
  const digest = globalThis.crypto?.subtle ? new Uint8Array(await crypto.subtle.digest('SHA-256', binaryToBytes(data) as BufferSource)) : binaryToBytes(await hashed(await load(), 'sha256', data));
  return Array.from(digest, (byte) => byte.toString(16).padStart(2, '0')).join('');
}

/** An RSA signature (RFC 8017, 8.2.2): what comes out of it has to be what the signer put in, to the last byte. */
function verifyRsa(forge: Forge, key: import('node-forge').pki.rsa.PublicKey, digestOid: string, digest: string, signature: string): boolean {
  const { asn1, jsbn, util } = forge;
  const { Class: { UNIVERSAL }, Type } = asn1;
  if (key.n.bitLength() > MAX_RSA_BITS || key.e.bitLength() > 64) throw new Unchecked('the key is too large');
  const size = Math.ceil(key.n.bitLength() / 8);
  const number = new jsbn.BigInteger(util.bytesToHex(signature) || '0', 16);
  if (signature.length !== size || number.compareTo(key.n) >= 0) return false;
  const info = asn1.toDer(asn1.create(UNIVERSAL, Type.SEQUENCE, true, [
    asn1.create(UNIVERSAL, Type.SEQUENCE, true, [
      asn1.create(UNIVERSAL, Type.OID, false, asn1.oidToDer(digestOid).getBytes()),
      asn1.create(UNIVERSAL, Type.NULL, false, ''),
    ]),
    asn1.create(UNIVERSAL, Type.OCTETSTRING, false, digest),
  ])).getBytes();
  if (size < info.length + 11) return false;
  const expected = `\0\x01${'\xff'.repeat(size - info.length - 3)}\0${info}`;
  return number.modPow(key.e, key.n).toString(16).padStart(size * 2, '0') === util.bytesToHex(expected);
}

/** An ECDSA signature by the key `spki`. */
async function verifyEcdsa(forge: Forge, spki: Asn1, digest: Digest, signature: string, data: string): Promise<boolean> {
  const { asn1 } = forge;
  const on = parts(parts(spki)[0])[1];
  const curve = typeof on?.value === 'string' && on.type === asn1.Type.OID ? CURVES[asn1.derToOid(on.value)] : undefined;
  if (!curve || !globalThis.crypto?.subtle) throw new Unchecked(UNKNOWN);
  // Two numbers above zero, written in the one way that DER has for them.
  let numbers: string[];
  try {
    const pair = asn1.fromDer(signature);
    numbers = parts(pair).map((one) => (one.type === asn1.Type.INTEGER && one.tagClass === asn1.Class.UNIVERSAL && typeof one.value === 'string' ? one.value : ''));
    if (pair.type !== asn1.Type.SEQUENCE || numbers.length !== 2 || asn1.toDer(pair).getBytes() !== signature) return false;
  } catch { return false; }
  if (numbers.some((one) => !/^(?:[\x01-\x7f]|\0[\x80-\xff])/.test(one))) return false;
  numbers = numbers.map((one) => one.replace(/^\0/, ''));
  if (numbers.some((one) => one.length > curve.size)) return false;
  // The browser wants them at full length one after the other.
  const algorithm = { name: 'ECDSA', namedCurve: curve.name, hash: WEB_DIGESTS[digest] };
  const key = await crypto.subtle.importKey('spki', binaryToBytes(asn1.toDer(spki).getBytes()) as BufferSource, algorithm, false, ['verify']);
  return crypto.subtle.verify(algorithm, key, binaryToBytes(numbers.map((one) => one.padStart(curve.size, '\0')).join('')) as BufferSource, binaryToBytes(data) as BufferSource);
}

/** One of the signatures over `signed`. */
async function verifySigner(forge: Forge, { sid, digest, attributes, algorithm, signature }: Signer, certificates: Asn1[], signed: string): Promise<Verdict> {
  const { asn1, pki } = forge;
  let who: string | null = null;
  const no = (status: 'invalid' | 'unchecked', why: { reason: string } | { note: string }): Verdict => ({ status, signer: who, emails: [], issuer: '', certificate: null, ...why });
  try {
    const found = signersCertificate(forge, sid, certificates);
    const info = await certInfo(found);
    who = info.label;
    if (BROKEN.test(digest.oid) || BROKEN.test(algorithm.oid)) return no('invalid', { reason: 'it is made with a method that is too weak to say anything' });
    const name = DIGESTS[digest.oid];
    const rsa = algorithm.oid in RSA;
    const of = rsa ? RSA[algorithm.oid] : ECDSA[algorithm.oid];
    if (!name || of === undefined) throw new Unchecked(UNKNOWN);
    must(digest.plain && algorithm.plain && (of === null || of === name));
    let covered = signed;
    if (attributes) {
      must(attributeValue(forge, attributes, pki.oids.contentType, asn1.Type.OID) === asn1.oidToDer(pki.oids.data).getBytes());
      if (attributeValue(forge, attributes, pki.oids.messageDigest, asn1.Type.OCTETSTRING) !== await hashed(forge, name, signed)) return no('invalid', { note: 'The message was changed after it was signed.' });
      // The signature covers the attributes, DER-encoded as a SET.
      covered = asn1.toDer(asn1.create(asn1.Class.UNIVERSAL, asn1.Type.SET, true, attributes)).getBytes();
    } else {
      // The attributes of another signature are no message.
      must(!signed.startsWith('\x31'));
    }
    const kind = found.spki && asn1.derToOid(parts(parts(found.spki)[0])[0].value as string);
    if (kind && kind !== EC_KEY) throw new Unchecked(UNKNOWN);
    // The method and the key are of one kind, or they do not belong together.
    const ok = rsa
      ? !kind && verifyRsa(forge, found.cert.publicKey as import('node-forge').pki.rsa.PublicKey, digest.oid, await hashed(forge, name, covered), signature)
      : Boolean(kind) && await verifyEcdsa(forge, found.spki!, name, signature, covered);
    if (!ok) return no('invalid', { note: 'The signature does not match.' });
    const now = Date.now() / 1000;
    const notes = [
      now > info.expires && 'The certificate has expired.',
      now < info.from && 'The certificate is not valid yet.',
      name === 'sha1' && 'It is made with SHA-1, which is weak.',
    ].filter(Boolean);
    return { status: 'valid', signer: who, emails: info.emails, issuer: info.issuer, certificate: info.pem, key: info.id, note: notes.join(' ') || undefined };
  } catch (err) {
    return no('unchecked', { reason: err instanceof Unchecked ? err.message : MALFORMED });
  }
}

/** Check the CMS signatures over `detached`, or over the content they are around: `content` is that, or null when it cannot be read. */
export async function verify(der: string, detached: string | null): Promise<{ content: string | null; signatures: Verdict[] }> {
  const forge = await load();
  const no = (reason: string, content = detached) => ({ content, signatures: [{ status: 'unchecked' as const, signer: null, emails: [], issuer: '', certificate: null, reason }] });
  let data: SignedData;
  try {
    data = signedData(forge, der);
  } catch (err) {
    return no(err instanceof Unchecked ? err.message : MALFORMED);
  }
  // It is around the message or beside it, not both.
  if (detached !== null && data.content !== null) return no(MALFORMED);
  const signed = detached ?? data.content;
  if (signed === null) return no('what was signed is not in the message');
  if (!data.signers.length) return no('nobody signed it', signed);
  const signatures: Verdict[] = [];
  for (const signer of data.signers) signatures.push(await verifySigner(forge, signer, data.certificates, signed));
  return { content: signed, signatures };
}

/** Decrypt CMS EnvelopedData (DER) with whichever of `keys` it was sent to. */
export async function decrypt(der: string, keys: Unlocked[]): Promise<string> {
  const forge = await load();
  let p7: {
    findRecipient(cert: import('node-forge').pki.Certificate): unknown;
    decrypt(recipient: unknown, key: import('node-forge').pki.rsa.PrivateKey): void;
    content: { bytes(): string } | null;
  };
  try {
    p7 = forge.pkcs7.messageFromAsn1(forge.asn1.fromDer(der, { strict: true, parseAllBytes: false } as never)) as never;
  } catch { throw new Error('This message is encrypted in a way that cannot be read here.'); }
  for (const unlocked of keys) {
    const recipient = p7.findRecipient(unlocked.cert);
    if (recipient) {
      try { p7.decrypt(recipient, unlocked.key); } catch { p7.content = null; }
      if (!p7.content) throw new Error('This message could not be decrypted: it is damaged, or encrypted in a way that is not known here.');
      return p7.content.bytes();
    }
  }
  throw new Error('This message was not encrypted to any of your certificates.');
}

/** `inner` encrypted to the certificates (PEM): CMS EnvelopedData, DER. */
export async function encrypt(inner: string, certificates: string[]): Promise<string> {
  const forge = await load();
  const p7 = forge.pkcs7.createEnvelopedData();
  for (const pem of certificates) p7.addRecipient(forge.pki.certificateFromPem(pem));
  p7.content = forge.util.createBuffer(inner);
  p7.encrypt(undefined, forge.pki.oids['aes256-CBC']);
  return forge.asn1.toDer(p7.toAsn1()).getBytes();
}
