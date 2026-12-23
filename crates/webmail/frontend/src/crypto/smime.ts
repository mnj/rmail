// S/MIME (RFC 8551) with node-forge, loaded only when needed: PKCS#12
// import, signatures, and enveloped data (RSA key transport, AES-256-CBC
// content). ECDSA, which node-forge does not know, is checked by the browser.
// Certificates are not checked against trusted roots here; the reader shows
// who a certificate names and who issued it.

import { isAddress } from '../mail/sender';
import { binaryToBytes } from './mime';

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
  const found = forge.pem.decode(pem).find((one) => /^(X509 |TRUSTED )?CERTIFICATE$/.test(one.type));
  if (!found) throw new Error('This is not a certificate.');
  return certInfo(readCertificate(forge, forge.asn1.fromDer(found.body)));
}

/** Why nothing can be encrypted to a certificate at the moment, if so. */
export function encryptionProblem({ from, expires, encrypts }: CertInfo, now = Date.now() / 1000): string | null {
  return now > expires ? 'has expired' : now < from ? 'is not valid yet' : encrypts ? null : 'cannot be used to encrypt';
}

export type Unlocked = { key: import('node-forge').pki.rsa.PrivateKey; cert: import('node-forge').pki.Certificate; chain: import('node-forge').pki.Certificate[] };

/** Open a PKCS#12 file (base64) with its password. */
export async function unlock(base64: string, password: string): Promise<Unlocked> {
  const forge = await load();
  const p12 = forge.pkcs12.pkcs12FromAsn1(forge.asn1.fromDer(atob(base64)), password);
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

/** `reason` says why it does not count, when it is not for what was signed; `note` is anything else about it. */
export type Verdict = { status: 'valid' | 'invalid'; signer: string | null; emails: string[]; issuer: string; certificate: string | null; key?: string; reason?: string; note?: string };

const DIGESTS: Record<string, 'sha1' | 'sha256' | 'sha384' | 'sha512'> = {
  '1.3.14.3.2.26': 'sha1',
  '2.16.840.1.101.3.4.2.1': 'sha256',
  '2.16.840.1.101.3.4.2.2': 'sha384',
  '2.16.840.1.101.3.4.2.3': 'sha512',
};
/** RSA with PKCS#1 v1.5, alone or with the digest in its name. */
const RSA = /^1\.2\.840\.113549\.1\.1\.(1|5|11|12|13)$/;
/** ECDSA, and the digest that goes with it. */
const ECDSA: Record<string, keyof typeof WEB_DIGESTS> = {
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

/** Whether CMS data (DER or BER) is signed rather than encrypted: a message does not always say. */
export const isSigned = (der: string) => der.slice(0, 32).includes('\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x07\x02');

/** The octets of an OCTET STRING, which in BER can be in pieces, and those in pieces again. */
function octets(forge: Forge, node: Asn1, out: string[] = []): string[] {
  if (node.tagClass !== forge.asn1.Class.UNIVERSAL || node.type !== forge.asn1.Type.OCTETSTRING) throw new Error('The signed content cannot be read.');
  if (typeof node.value === 'string') out.push(node.value);
  else for (const piece of node.value) octets(forge, piece, out);
  return out;
}

/**
 * CMS SignedData (RFC 5652, 5.1). node-forge has a reader of its own, but that
 * loses the content that is inside, and refuses certificates without an RSA
 * key and signers named by the identifier of their key.
 */
function signedData(forge: Forge, der: string): { content: string | null; certificates: Asn1[]; signer: Asn1 | undefined } {
  const { asn1, pki } = forge;
  const [type, wrapped] = parts(asn1.fromDer(der));
  if (typeof type?.value !== 'string' || asn1.derToOid(type.value) !== pki.oids.signedData) throw new Error('The signature cannot be read.');
  const [, , inside, ...rest] = parts(parts(wrapped)[0]);
  const [contentType, content] = parts(inside);
  if (typeof contentType?.value !== 'string' || asn1.derToOid(contentType.value) !== pki.oids.data) throw new Error('What was signed is not a message.');
  return {
    content: content ? octets(forge, parts(content)[0]).join('') : null,
    certificates: parts(rest.find((one) => one.tagClass === asn1.Class.CONTEXT_SPECIFIC && one.type === 0)),
    signer: parts(rest.find((one) => one.tagClass === asn1.Class.UNIVERSAL && one.type === asn1.Type.SET))[0],
  };
}

/** The certificate that a signer is named by: the issuer and serial number of it, or the identifier of its key. */
function signersCertificate(forge: Forge, sid: Asn1, certificates: Asn1[]): Read | null {
  // One that cannot be read may be anything, such as an authority's.
  const all = certificates.flatMap((one) => { try { return [readCertificate(forge, one)]; } catch { return []; } });
  const [issuer, number] = parts(sid);
  if (!issuer) return all.find(({ cert }) => typeof sid.value === 'string' && (cert.getExtension('subjectKeyIdentifier') as { subjectKeyIdentifier?: string } | null)?.subjectKeyIdentifier === forge.util.bytesToHex(sid.value)) ?? null;
  const plain = (hex: string) => hex.replace(/^0+/, '');
  const serial = typeof number?.value === 'string' ? plain(forge.util.bytesToHex(number.value)) : null;
  const numbered = all.filter(({ cert }) => plain(cert.serialNumber) === serial);
  // Two in a chain can have the same number, each from its own issuer.
  const name = forge.asn1.toDer(issuer).getBytes();
  return numbered.find(({ cert }) => {
    const fields = parts(cert.tbsCertificate as Asn1);
    return forge.asn1.toDer(fields[fields[0].tagClass === forge.asn1.Class.CONTEXT_SPECIFIC ? 3 : 2]).getBytes() === name;
  }) ?? numbered[0] ?? (all.length === 1 ? all[0] : null);
}

/** An ECDSA signature by the key `spki`, or null when it cannot be checked here. */
async function verifyEcdsa(forge: Forge, spki: Asn1, digest: keyof typeof WEB_DIGESTS, signature: string, data: string): Promise<boolean | null> {
  const { asn1 } = forge;
  const [kind, on] = parts(parts(spki)[0]);
  const curve = typeof on?.value === 'string' && on.type === asn1.Type.OID ? CURVES[asn1.derToOid(on.value)] : undefined;
  if (asn1.derToOid(kind.value as string) !== '1.2.840.10045.2.1' || !curve || !globalThis.crypto?.subtle) return null;
  // Two numbers, which the browser wants at full length one after the other.
  const numbers = parts(asn1.fromDer(signature)).map((one) => (typeof one.value === 'string' ? one.value.replace(/^\0+/, '') : ''));
  if (numbers.length !== 2 || numbers.some((one) => one.length > curve.size)) return false;
  const algorithm = { name: 'ECDSA', namedCurve: curve.name, hash: WEB_DIGESTS[digest] };
  const key = await crypto.subtle.importKey('spki', binaryToBytes(asn1.toDer(spki).getBytes()) as BufferSource, algorithm, false, ['verify']);
  return crypto.subtle.verify(algorithm, key, binaryToBytes(numbers.map((one) => one.padStart(curve.size, '\0')).join('')) as BufferSource, binaryToBytes(data) as BufferSource);
}

/** Check a CMS signature over `content` (detached), or over the content it carries. */
export async function verify(signatureDer: string, content: string | null): Promise<Verdict & { content: string }> {
  const forge = await load();
  const asn1 = forge.asn1;
  const { content: carried, certificates, signer } = signedData(forge, signatureDer);
  const signed = content ?? carried ?? '';
  const fail = (why: { reason: string } | { note: string }, cert?: Certificate) => ({
    status: 'invalid' as const, signer: cert ? attribute(cert.subject, 'CN') : null, emails: [], issuer: '', certificate: null, content: signed, ...why,
  });
  if (content === null && carried === null) return fail({ reason: 'what was signed is not in the message' });
  if (!signer) return fail({ reason: 'nobody signed the message' });
  const fields = parts(signer);
  const found = signersCertificate(forge, fields[1], certificates);
  if (!found) return fail({ reason: 'the signer’s certificate is not in the message' });
  const { cert, spki } = found;
  const oid = (node: Asn1 | undefined) => { const value = parts(node)[0]?.value; return typeof value === 'string' ? asn1.derToOid(value) : ''; };
  const unknown = () => fail({ reason: 'it is made in a way that cannot be checked here' }, cert);
  const name = DIGESTS[oid(fields[2])];
  if (!name) return unknown();
  const hash = (data: string) => { const md = forge.md[name].create(); md.update(data); return md; };
  let index = 3;
  let covered = signed;
  const attrs = fields[3];
  if (attrs && attrs.tagClass === asn1.Class.CONTEXT_SPECIFIC && attrs.type === 0) {
    index = 4;
    const digest = parts(attrs).find((attr) => oid(attr) === forge.pki.oids.messageDigest);
    if (parts(parts(digest)[1])[0]?.value !== hash(signed).digest().getBytes()) return fail({ note: 'The message was changed after it was signed.' }, cert);
    // The signature covers the attributes, DER-encoded as a SET.
    covered = asn1.toDer(asn1.create(asn1.Class.UNIVERSAL, asn1.Type.SET, true, parts(attrs))).getBytes();
  }
  const made = oid(fields[index]);
  const signature = fields[index + 1]?.value;
  let ok: boolean | null = false;
  try {
    if (typeof signature !== 'string') ok = false;
    else if (spki) ok = ECDSA[made] ? await verifyEcdsa(forge, spki, ECDSA[made], signature, covered) : null;
    else ok = RSA.test(made) ? (cert.publicKey as import('node-forge').pki.rsa.PublicKey).verify(hash(covered).digest().getBytes(), signature) : null;
  } catch { ok = false; }
  if (ok === null) return unknown();
  const described = await certInfo(found);
  if (!ok) return { ...fail({ note: 'The signature does not match.' }), signer: described.label };
  return {
    status: 'valid', signer: described.label, emails: described.emails, issuer: described.issuer, certificate: described.pem, key: described.id, content: signed,
    note: Date.now() / 1000 > described.expires ? 'The certificate has expired.' : undefined,
  };
}

/** Decrypt CMS EnvelopedData (DER) with whichever of `keys` it was sent to. */
export async function decrypt(der: string, keys: Unlocked[]): Promise<string> {
  const forge = await load();
  const p7 = forge.pkcs7.messageFromAsn1(forge.asn1.fromDer(der)) as unknown as {
    findRecipient(cert: import('node-forge').pki.Certificate): unknown;
    decrypt(recipient: unknown, key: import('node-forge').pki.rsa.PrivateKey): void;
    content: { bytes(): string };
  };
  for (const unlocked of keys) {
    const recipient = p7.findRecipient(unlocked.cert);
    if (recipient) {
      p7.decrypt(recipient, unlocked.key);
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
