// RSA PKCS#1 v1.5, RSASSA-PSS and ECDSA signature verification.

import {
  bigIntBitLength,
  bigIntByteLength,
  bigIntBytes,
  concatBytes,
  modBig,
  modInverseBig,
  modPowBig,
  sameBytes,
  unsignedBigInt,
  xorBytes
} from './bytes';
import { FormatException } from './asn1';
import { HashAlgorithm } from './hash';
import { PublicKey, PublicKeyKind } from './public_key';
import {
  Tlv,
  derObjectIdentifier,
  derOctetString,
  derSequence,
  parseUntrusted,
  tlv
} from './tlv';
import { EcPoint } from './ec';

export function verifySignature(
  key: PublicKey,
  algorithm: Tlv,
  data: Uint8Array,
  signature: Uint8Array,
  defaultHash: HashAlgorithm | null = null
): boolean {
  return parseUntrusted((): boolean =>
    verifySignatureUnchecked(key, algorithm, data, signature, defaultHash));
}

function verifySignatureUnchecked(
  key: PublicKey,
  algorithm: Tlv,
  data: Uint8Array,
  signature: Uint8Array,
  defaultHash: HashAlgorithm | null
): boolean {
  const fields = algorithm.children;
  if (fields.length === 0) {
    throw new FormatException('No signature algorithm');
  }
  const oid = fields[0].objectIdentifier;
  const hashOr = (hash: HashAlgorithm | null): HashAlgorithm => {
    if (hash !== null) {
      return hash;
    }
    if (defaultHash !== null) {
      return defaultHash;
    }
    throw new FormatException('No hash for signature algorithm ' + oid);
  };

  if (oid === '1.2.840.113549.1.1.10') {
    if (key.kind !== PublicKeyKind.RSA) {
      return false;
    }
    const params = pssParameters(fields.length > 1 ? fields[1] : null);
    return verifyRsaPss(key, params.hash, params.mgfHash, data, signature);
  }
  const rsaHash = rsaHashes.get(oid);
  if (rsaHash !== undefined || oid === '1.2.840.113549.1.1.1') {
    if (key.kind !== PublicKeyKind.RSA) {
      return false;
    }
    const hash = rsaHash === undefined ? hashOr(null) : hashOr(rsaHash);
    return verifyRsaPkcs1(key, hash, data, signature);
  }
  const ecdsaHash = ecdsaHashes.get(oid);
  const plainHash = plainEcdsaHashes.get(oid);
  if (ecdsaHash !== undefined || plainHash !== undefined) {
    if (key.kind !== PublicKeyKind.EC) {
      return false;
    }
    const plain = plainHash !== undefined;
    const hash = hashOr(plain ? plainHash! : ecdsaHash!);
    let r: bigint;
    let s: bigint;
    if (plain) {
      const rs = plainSignature(key, signature);
      if (rs === null) {
        return false;
      }
      r = rs.r;
      s = rs.s;
    } else {
      const rs = derSignature(signature);
      if (rs === null) {
        return false;
      }
      r = rs.r;
      s = rs.s;
    }
    return verifyEcdsa(key, hash.digest(data), r, s);
  }
  throw new FormatException('Unsupported signature algorithm ' + oid);
}

export class EcdsaRs {
  readonly r: bigint;
  readonly s: bigint;

  constructor(r: bigint, s: bigint) {
    this.r = r;
    this.s = s;
  }
}

export function ecdsaSignature(key: PublicKey, signature: Uint8Array): EcdsaRs | null {
  const der = derSignature(signature);
  if (der !== null) {
    return der;
  }
  return plainSignature(key, signature);
}

function derSignature(signature: Uint8Array): EcdsaRs | null {
  try {
    const sequence = Tlv.parse(signature);
    const values = sequence.children;
    if (sequence.tag !== 0x30 || values.length !== 2 ||
      sequence.encoded.length !== signature.length) {
      return null;
    }
    return new EcdsaRs(values[0].integer, values[1].integer);
  } catch (e) {
    return null;
  }
}

function plainSignature(key: PublicKey, signature: Uint8Array): EcdsaRs | null {
  if (signature.length % 2 !== 0 || signature.length === 0) {
    return null;
  }
  const half = signature.length / 2;
  return new EcdsaRs(
    unsignedBigInt(signature.subarray(0, half)),
    unsignedBigInt(signature.subarray(half))
  );
}

export function verifyEcdsa(
  key: PublicKey,
  digest: Uint8Array,
  r: bigint,
  s: bigint
): boolean {
  const curve = key.ecCurve!;
  const pointKey = key.ecPoint!;
  const n = curve.n;
  if (r <= BigInt(0) || r >= n || s <= BigInt(0) || s >= n) {
    return false;
  }
  const e = truncatedDigest(digest, n);
  const w = modInverseBig(s, n);
  const first = curve.multiplyGenerator(modBig(e * w, n));
  const second = curve.multiply(modBig(r * w, n), pointKey);
  let point: EcPoint | null;
  if (first === null) {
    point = second;
  } else if (second === null) {
    point = first;
  } else {
    point = curve.add(first, second);
  }
  if (point === null) {
    return false;
  }
  return modBig(point.x, n) === r;
}

function truncatedDigest(digest: Uint8Array, n: bigint): bigint {
  let e = unsignedBigInt(digest);
  const excess = digest.length * 8 - bigIntBitLength(n);
  if (excess > 0) {
    e >>= BigInt(excess);
  }
  return e;
}

export function rsaOpen(key: PublicKey, signature: Uint8Array): Uint8Array | null {
  const size = key.rsaSize;
  if (signature.length > size) {
    return null;
  }
  const s = unsignedBigInt(signature);
  if (s >= key.rsaModulus) {
    return null;
  }
  return bigIntBytes(modPowBig(s, key.rsaExponent, key.rsaModulus), size);
}

export function pkcs1Encoding(
  key: PublicKey,
  hash: HashAlgorithm,
  data: Uint8Array
): Uint8Array {
  const info = derSequence([
    derSequence([derObjectIdentifier(hash.objectIdentifier), tlv(0x05, new Uint8Array(0))]),
    derOctetString(hash.digest(data))
  ]);
  const size = key.rsaSize;
  const padding = size - info.length - 3;
  if (padding < 8) {
    throw new FormatException('RSA key too short');
  }
  const prefix = new Uint8Array(2 + padding + 1);
  prefix[0] = 0x00;
  prefix[1] = 0x01;
  for (let i = 0; i < padding; i++) {
    prefix[2 + i] = 0xFF;
  }
  prefix[2 + padding] = 0x00;
  return concatBytes([prefix, info]);
}

export function verifyRsaPkcs1(
  key: PublicKey,
  hash: HashAlgorithm,
  data: Uint8Array,
  signature: Uint8Array
): boolean {
  const opened = rsaOpen(key, signature);
  if (opened === null) {
    return false;
  }
  const expected = pkcs1Encoding(key, hash, data);
  if (sameBytes(opened, expected)) {
    return true;
  }
  const info = derSequence([
    derSequence([derObjectIdentifier(hash.objectIdentifier)]),
    derOctetString(hash.digest(data))
  ]);
  const size = key.rsaSize;
  const padding = size - info.length - 3;
  if (padding < 8) {
    return false;
  }
  const prefix = new Uint8Array(2 + padding + 1);
  prefix[0] = 0x00;
  prefix[1] = 0x01;
  for (let i = 0; i < padding; i++) {
    prefix[2 + i] = 0xFF;
  }
  prefix[2 + padding] = 0x00;
  return sameBytes(opened, concatBytes([prefix, info]));
}

export function verifyRsaPss(
  key: PublicKey,
  hash: HashAlgorithm,
  mgfHash: HashAlgorithm,
  data: Uint8Array,
  signature: Uint8Array
): boolean {
  const opened = rsaOpen(key, signature);
  if (opened === null) {
    return false;
  }
  const emBits = bigIntBitLength(key.rsaModulus) - 1;
  const emLength = (emBits + 7) >> 3;
  if (opened.length > emLength && opened[0] !== 0) {
    return false;
  }
  const em = opened.subarray(opened.length - emLength);
  const hLength = hash.length;
  if (emLength < hLength + 2 || em[em.length - 1] !== 0xBC) {
    return false;
  }
  const maskedDb = em.subarray(0, emLength - hLength - 1);
  const h = em.subarray(emLength - hLength - 1, emLength - 1);
  const unusedBits = 8 * emLength - emBits;
  const topMask = 0xFF >> unusedBits;
  if (((maskedDb[0] & (~topMask)) & 0xFF) !== 0) {
    return false;
  }
  const db = xorBytes(maskedDb, mgf1(mgfHash, h, maskedDb.length));
  db[0] &= topMask;
  let separator = 0;
  while (separator < db.length && db[separator] === 0) {
    separator++;
  }
  if (separator === db.length || db[separator] !== 0x01) {
    return false;
  }
  const salt = db.subarray(separator + 1);
  const expected = hash.digest(concatBytes([
    new Uint8Array(8),
    hash.digest(data),
    salt
  ]));
  return sameBytes(expected, h);
}

export function mgf1(hash: HashAlgorithm, seed: Uint8Array, length: number): Uint8Array {
  const out: Uint8Array[] = [];
  let total = 0;
  for (let counter = 0; total < length; counter++) {
    const c = new Uint8Array(4);
    c[0] = (counter >>> 24) & 0xFF;
    c[1] = (counter >>> 16) & 0xFF;
    c[2] = (counter >>> 8) & 0xFF;
    c[3] = counter & 0xFF;
    const piece = hash.digest(concatBytes([seed, c]));
    out.push(piece);
    total += piece.length;
  }
  const all = concatBytes(out);
  return all.subarray(0, length);
}

class PssParams {
  readonly hash: HashAlgorithm;
  readonly mgfHash: HashAlgorithm;

  constructor(hash: HashAlgorithm, mgfHash: HashAlgorithm) {
    this.hash = hash;
    this.mgfHash = mgfHash;
  }
}

function pssParameters(parameters: Tlv | null): PssParams {
  let hash = HashAlgorithm.SHA1;
  let mgfHash = HashAlgorithm.SHA1;
  if (parameters === null || parameters.tag !== 0x30) {
    return new PssParams(hash, mgfHash);
  }
  const hashOf = (algorithm: Tlv): HashAlgorithm => {
    const oid = algorithm.children[0].objectIdentifier;
    const found = HashAlgorithm.fromObjectIdentifier(oid);
    if (found === null) {
      throw new FormatException('Unsupported PSS hash ' + oid);
    }
    return found;
  };
  const fields = parameters.children;
  for (let i = 0; i < fields.length; i++) {
    const field = fields[i];
    const content = field.children;
    if (content.length === 0) {
      continue;
    }
    if (field.tag === 0xA0) {
      hash = hashOf(content[0]);
    }
    if (field.tag === 0xA1) {
      const mgf = content[0].children;
      if (mgf.length > 1) {
        mgfHash = hashOf(mgf[1]);
      }
    }
  }
  return new PssParams(hash, mgfHash);
}

const rsaHashes = new Map<string, HashAlgorithm | null>();
rsaHashes.set('1.2.840.113549.1.1.1', null);
rsaHashes.set('1.2.840.113549.1.1.5', HashAlgorithm.SHA1);
rsaHashes.set('1.2.840.113549.1.1.14', HashAlgorithm.SHA224);
rsaHashes.set('1.2.840.113549.1.1.11', HashAlgorithm.SHA256);
rsaHashes.set('1.2.840.113549.1.1.12', HashAlgorithm.SHA384);
rsaHashes.set('1.2.840.113549.1.1.13', HashAlgorithm.SHA512);

const ecdsaHashes = new Map<string, HashAlgorithm | null>();
ecdsaHashes.set('1.2.840.10045.2.1', null);
ecdsaHashes.set('1.2.840.10045.4.1', HashAlgorithm.SHA1);
ecdsaHashes.set('1.2.840.10045.4.3.1', HashAlgorithm.SHA224);
ecdsaHashes.set('1.2.840.10045.4.3.2', HashAlgorithm.SHA256);
ecdsaHashes.set('1.2.840.10045.4.3.3', HashAlgorithm.SHA384);
ecdsaHashes.set('1.2.840.10045.4.3.4', HashAlgorithm.SHA512);

const plainEcdsaHashes = new Map<string, HashAlgorithm>();
plainEcdsaHashes.set('0.4.0.127.0.7.1.1.4.1.1', HashAlgorithm.SHA1);
plainEcdsaHashes.set('0.4.0.127.0.7.1.1.4.1.2', HashAlgorithm.SHA224);
plainEcdsaHashes.set('0.4.0.127.0.7.1.1.4.1.3', HashAlgorithm.SHA256);
plainEcdsaHashes.set('0.4.0.127.0.7.1.1.4.1.4', HashAlgorithm.SHA384);
plainEcdsaHashes.set('0.4.0.127.0.7.1.1.4.1.5', HashAlgorithm.SHA512);
