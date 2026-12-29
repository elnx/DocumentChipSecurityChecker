// X.509 Document Signer certificate parsing and formatting.

import {
  base64Encode,
  bigIntBitLength,
  hexString,
  sameBytes
} from './bytes';
import { Asn1Element, FormatException } from './asn1';
import { sha256 } from './hash';
import { PublicKey } from './public_key';
import { Tlv } from './tlv';
import { verifySignature } from './signature';

const OID_RSA_ENCRYPTION = '1.2.840.113549.1.1.1';
const OID_EC_PUBLIC_KEY = '1.2.840.10045.2.1';
const OID_SUBJECT_KEY_IDENTIFIER = '2.5.29.14';
const OID_CRL_DISTRIBUTION_POINTS = '2.5.29.31';

const DN_OID_NAMES = new Map<string, string>();
DN_OID_NAMES.set('2.5.4.3', 'CN');
DN_OID_NAMES.set('2.5.4.6', 'C');
DN_OID_NAMES.set('2.5.4.7', 'L');
DN_OID_NAMES.set('2.5.4.8', 'ST');
DN_OID_NAMES.set('2.5.4.10', 'O');
DN_OID_NAMES.set('2.5.4.11', 'OU');
DN_OID_NAMES.set('2.5.4.5', 'serialNumber');
DN_OID_NAMES.set('1.2.840.113549.1.9.1', 'emailAddress');

const NAMED_CURVE_BITS = new Map<string, number>();
NAMED_CURVE_BITS.set('1.2.840.10045.3.1.7', 256);
NAMED_CURVE_BITS.set('1.3.132.0.34', 384);
NAMED_CURVE_BITS.set('1.3.132.0.35', 521);
NAMED_CURVE_BITS.set('1.3.36.3.3.2.8.1.1.7', 256);
NAMED_CURVE_BITS.set('1.3.36.3.3.2.8.1.1.11', 384);
NAMED_CURVE_BITS.set('1.3.36.3.3.2.8.1.1.13', 512);

export class NameAttribute {
  readonly oid: string;
  readonly value: string;

  constructor(oid: string, value: string) {
    this.oid = oid;
    this.value = value;
  }
}

export class IcaoName {
  readonly encoded: Uint8Array;
  readonly attributes: NameAttribute[];

  constructor(encoded: Uint8Array, attributes: NameAttribute[]) {
    this.encoded = encoded;
    this.attributes = attributes;
  }

  static fromTlv(name: Tlv): IcaoName {
    const attributes: NameAttribute[] = [];
    const sets = name.children;
    for (let i = 0; i < sets.length; i++) {
      const setChildren = sets[i].children;
      for (let j = 0; j < setChildren.length; j++) {
        const parts = setChildren[j].children;
        if (parts.length !== 2) {
          continue;
        }
        let value = '';
        try {
          value = parts[1].text;
        } catch (e) {
          value = hexString(parts[1].value);
        }
        attributes.push(new NameAttribute(parts[0].objectIdentifier, value));
      }
    }
    return new IcaoName(name.encoded.slice(), attributes);
  }

  valueOf(oid: string): string | null {
    for (let i = 0; i < this.attributes.length; i++) {
      if (this.attributes[i].oid === oid) {
        return this.attributes[i].value;
      }
    }
    return null;
  }

  matches(other: IcaoName): boolean {
    if (sameBytes(this.encoded, other.encoded)) {
      return true;
    }
    if (this.attributes.length !== other.attributes.length) {
      return false;
    }
    const normal = (value: string): string => value.trim().replace(/\s+/g, ' ').toLowerCase();
    for (let i = 0; i < this.attributes.length; i++) {
      const a = this.attributes[i];
      const b = other.attributes[i];
      if (a.oid !== b.oid || normal(a.value) !== normal(b.value)) {
        return false;
      }
    }
    return true;
  }
}

export class DsCertificateInfo {
  readonly derBytes: Uint8Array;
  readonly issuerDerBytes: Uint8Array;
  readonly subject: string;
  readonly issuer: string;
  readonly serialNumberHex: string;
  readonly serialNumber: bigint;
  readonly sha256Fingerprint: string;
  readonly publicKeyAlgorithm: string;
  readonly keyBitLength: number | null;
  readonly rsaModulus: bigint | null;
  readonly rsaExponent: bigint | null;
  readonly notBefore: Date | null;
  readonly notAfter: Date | null;
  readonly crlDistributionPoints: string[];
  readonly subjectKeyIdentifierHex: string | null;
  readonly subjectKeyIdentifier: Uint8Array | null;
  readonly crlExtensionMalformed: boolean;
  readonly publicKey: PublicKey | null;
  readonly issuerName: IcaoName;
  readonly tbsDer: Uint8Array;
  readonly signatureAlgorithmDer: Uint8Array;
  readonly signature: Uint8Array;

  constructor(
    derBytes: Uint8Array,
    issuerDerBytes: Uint8Array,
    subject: string,
    issuer: string,
    serialNumberHex: string,
    serialNumber: bigint,
    sha256Fingerprint: string,
    publicKeyAlgorithm: string,
    keyBitLength: number | null,
    rsaModulus: bigint | null,
    rsaExponent: bigint | null,
    notBefore: Date | null,
    notAfter: Date | null,
    crlDistributionPoints: string[],
    subjectKeyIdentifierHex: string | null,
    subjectKeyIdentifier: Uint8Array | null,
    crlExtensionMalformed: boolean,
    publicKey: PublicKey | null,
    issuerName: IcaoName,
    tbsDer: Uint8Array,
    signatureAlgorithmDer: Uint8Array,
    signature: Uint8Array
  ) {
    this.derBytes = derBytes;
    this.issuerDerBytes = issuerDerBytes;
    this.subject = subject;
    this.issuer = issuer;
    this.serialNumberHex = serialNumberHex;
    this.serialNumber = serialNumber;
    this.sha256Fingerprint = sha256Fingerprint;
    this.publicKeyAlgorithm = publicKeyAlgorithm;
    this.keyBitLength = keyBitLength;
    this.rsaModulus = rsaModulus;
    this.rsaExponent = rsaExponent;
    this.notBefore = notBefore;
    this.notAfter = notAfter;
    this.crlDistributionPoints = crlDistributionPoints;
    this.subjectKeyIdentifierHex = subjectKeyIdentifierHex;
    this.subjectKeyIdentifier = subjectKeyIdentifier;
    this.crlExtensionMalformed = crlExtensionMalformed;
    this.publicKey = publicKey;
    this.issuerName = issuerName;
    this.tbsDer = tbsDer;
    this.signatureAlgorithmDer = signatureAlgorithmDer;
    this.signature = signature;
  }

  get sha256FingerprintColon(): string {
    let out = '';
    for (let i = 0; i < this.sha256Fingerprint.length; i += 2) {
      if (i > 0) {
        out += ':';
      }
      out += this.sha256Fingerprint.substring(i, i + 2);
    }
    return out;
  }

  get pem(): string {
    const b64 = base64Encode(this.derBytes);
    let out = '-----BEGIN CERTIFICATE-----\n';
    for (let i = 0; i < b64.length; i += 64) {
      const end = i + 64 < b64.length ? i + 64 : b64.length;
      out += b64.substring(i, end) + '\n';
    }
    return out + '-----END CERTIFICATE-----\n';
  }

  isSignedBy(issuer: DsCertificateInfo): boolean {
    if (this.publicKey === null) {
      return false;
    }
    const algorithm = Tlv.parse(this.signatureAlgorithmDer);
    return verifySignature(issuer.publicKey!, algorithm, this.tbsDer, this.signature);
  }
}

class SubjectPublicKeyResult {
  readonly algorithm: string;
  readonly keyBitLength: number | null;
  readonly rsaModulus: bigint | null;
  readonly rsaExponent: bigint | null;

  constructor(
    algorithm: string,
    keyBitLength: number | null,
    rsaModulus: bigint | null,
    rsaExponent: bigint | null
  ) {
    this.algorithm = algorithm;
    this.keyBitLength = keyBitLength;
    this.rsaModulus = rsaModulus;
    this.rsaExponent = rsaExponent;
  }
}

class CrlUrlsResult {
  readonly urls: string[];
  readonly malformed: boolean;

  constructor(urls: string[], malformed: boolean) {
    this.urls = urls;
    this.malformed = malformed;
  }
}

class SkiResult {
  readonly bytes: Uint8Array | null;

  constructor(bytes: Uint8Array | null) {
    this.bytes = bytes;
  }
}

export function parseX509Certificate(derBytes: Uint8Array): DsCertificateInfo {
  const parsed = Asn1Element.parse(derBytes);
  const certElem = parsed.element;
  if (parsed.next !== derBytes.length) {
    throw new FormatException('Unexpected trailing bytes after X.509 certificate');
  }
  if (!certElem.isUniversal || certElem.tagNumber !== 16 || certElem.children.length < 3) {
    throw new FormatException('Invalid X.509 Certificate structure');
  }

  const tbs = certElem.children[0];
  if (!tbs.isUniversal || tbs.tagNumber !== 16) {
    throw new FormatException('Invalid X.509 TBSCertificate');
  }

  let idx = 0;
  if (idx < tbs.children.length && tbs.children[idx].isContextSpecific &&
    tbs.children[idx].tagNumber === 0) {
    idx++;
  }
  if (idx + 5 >= tbs.children.length) {
    throw new FormatException('Truncated X.509 TBSCertificate');
  }

  const serialElem = tbs.children[idx++];
  if (!serialElem.isUniversal || serialElem.tagNumber !== 2) {
    throw new FormatException('Invalid X.509 serialNumber');
  }
  const serialBigInt = serialElem.decodeUnsignedBigInt();
  const serialHex = serialBigInt.toString(16).toUpperCase();

  idx++; // signature AlgorithmIdentifier

  const issuerElem = tbs.children[idx++];
  const issuer = formatDistinguishedName(issuerElem);
  const issuerName = IcaoName.fromTlv(Tlv.parse(issuerElem.rawBytes.slice()));

  const validityElem = tbs.children[idx++];
  let notBefore: Date | null = null;
  let notAfter: Date | null = null;
  if (validityElem.children.length >= 2) {
    notBefore = validityElem.children[0].decodeTime();
    notAfter = validityElem.children[1].decodeTime();
  }

  const subject = formatDistinguishedName(tbs.children[idx++]);

  const spkiElem = tbs.children[idx++];
  const pubKey = parseSubjectPublicKeyInfo(spkiElem);
  let publicKey: PublicKey | null = null;
  try {
    publicKey = PublicKey.parse(spkiElem.rawBytes.slice());
  } catch (e) {
    publicKey = null;
  }

  const crlUrls: string[] = [];
  let skiBytes: Uint8Array | null = null;
  let skiHex: string | null = null;
  let crlMalformed = false;
  for (let i = idx; i < tbs.children.length; i++) {
    const field = tbs.children[i];
    if (field.isContextSpecific && field.tagNumber === 3 && field.children.length > 0) {
      const extSeq = field.children[0];
      const crl = extractCrlUrls(extSeq);
      for (let k = 0; k < crl.urls.length; k++) {
        crlUrls.push(crl.urls[k]);
      }
      crlMalformed = crlMalformed || crl.malformed;
      if (skiBytes === null) {
        const ski = extractSubjectKeyIdentifier(extSeq);
        if (ski.bytes !== null) {
          skiBytes = ski.bytes;
          skiHex = hexString(ski.bytes);
        }
      }
    }
  }

  const exactDer = certElem.rawBytes.slice();
  const fpHex = hexString(sha256(exactDer));
  const sigAlgDer = certElem.children[1].rawBytes.slice();
  const signature = certElem.children[2].decodeBitStringBytes().slice();

  return new DsCertificateInfo(
    exactDer,
    issuerElem.rawBytes.slice(),
    subject,
    issuer,
    serialHex,
    serialBigInt,
    fpHex,
    pubKey.algorithm,
    pubKey.keyBitLength,
    pubKey.rsaModulus,
    pubKey.rsaExponent,
    notBefore,
    notAfter,
    crlUrls,
    skiHex,
    skiBytes,
    crlMalformed,
    publicKey,
    issuerName,
    tbs.rawBytes.slice(),
    sigAlgDer,
    signature
  );
}

function formatDistinguishedName(nameSeq: Asn1Element): string {
  const parts: string[] = [];
  for (let i = 0; i < nameSeq.children.length; i++) {
    const rdnSet = nameSeq.children[i];
    for (let j = 0; j < rdnSet.children.length; j++) {
      const atv = rdnSet.children[j];
      if (atv.children.length >= 2) {
        const oid = atv.children[0].decodeOid();
        const label = DN_OID_NAMES.get(oid) ?? oid;
        const val = atv.children[1].decodeString();
        parts.push(label + '=' + val);
      }
    }
  }
  return parts.join(', ');
}

function parseSubjectPublicKeyInfo(spki: Asn1Element): SubjectPublicKeyResult {
  if (spki.children.length < 2) {
    return new SubjectPublicKeyResult('Unknown', null, null, null);
  }
  const algSeq = spki.children[0];
  const algOid = algSeq.children.length > 0 ? algSeq.children[0].decodeOid() : 'Unknown';
  const pubKeyBitString = spki.children[1].decodeBitStringBytes();

  if (algOid === OID_RSA_ENCRYPTION) {
    const rsaSeq = Asn1Element.parse(pubKeyBitString).element;
    if (rsaSeq.children.length >= 2) {
      const n = rsaSeq.children[0].decodeUnsignedBigInt();
      const e = rsaSeq.children[1].decodeUnsignedBigInt();
      return new SubjectPublicKeyResult('RSA', bigIntBitLength(n), n, e);
    }
    return new SubjectPublicKeyResult('RSA', null, null, null);
  }

  if (algOid === OID_EC_PUBLIC_KEY) {
    let bits: number | null = null;
    if (algSeq.children.length >= 2 && algSeq.children[1].isUniversal &&
      algSeq.children[1].tagNumber === 6) {
      const curveOid = algSeq.children[1].decodeOid();
      const found = NAMED_CURVE_BITS.get(curveOid);
      if (found !== undefined) {
        bits = found;
      }
    }
    if (bits === null && pubKeyBitString.length > 1 && pubKeyBitString[0] === 0x04) {
      bits = Math.floor((pubKeyBitString.length - 1) / 2) * 8;
    }
    return new SubjectPublicKeyResult('ECDSA', bits, null, null);
  }

  return new SubjectPublicKeyResult(algOid, null, null, null);
}

function extractSubjectKeyIdentifier(extensionsSeq: Asn1Element): SkiResult {
  for (let i = 0; i < extensionsSeq.children.length; i++) {
    const ext = extensionsSeq.children[i];
    if (ext.children.length < 2) {
      continue;
    }
    let oid = '';
    try {
      oid = ext.children[0].decodeOid();
    } catch (e) {
      continue;
    }
    if (oid !== OID_SUBJECT_KEY_IDENTIFIER) {
      continue;
    }
    const extnValue = ext.children[ext.children.length - 1];
    try {
      const octetStr = Asn1Element.parse(extnValue.valueBytes).element;
      if (octetStr.isUniversal && octetStr.tagNumber === 4) {
        return new SkiResult(octetStr.valueBytes.slice());
      }
    } catch (e) {
      return new SkiResult(null);
    }
  }
  return new SkiResult(null);
}

function extractCrlUrls(extensionsSeq: Asn1Element): CrlUrlsResult {
  const urls: string[] = [];
  let malformed = false;
  for (let i = 0; i < extensionsSeq.children.length; i++) {
    const ext = extensionsSeq.children[i];
    if (ext.children.length < 2) {
      continue;
    }
    let oid = '';
    try {
      oid = ext.children[0].decodeOid();
    } catch (e) {
      continue;
    }
    if (oid !== OID_CRL_DISTRIBUTION_POINTS) {
      continue;
    }
    const extnValue = ext.children[ext.children.length - 1];
    try {
      const cdpSeq = Asn1Element.parse(extnValue.valueBytes).element;
      for (let d = 0; d < cdpSeq.children.length; d++) {
        const dp = cdpSeq.children[d];
        for (let f = 0; f < dp.children.length; f++) {
          const dpField = dp.children[f];
          if (dpField.isContextSpecific && dpField.tagNumber === 0) {
            for (let n = 0; n < dpField.children.length; n++) {
              const dpn = dpField.children[n];
              if (dpn.isContextSpecific && dpn.tagNumber === 0) {
                for (let g = 0; g < dpn.children.length; g++) {
                  const gn = dpn.children[g];
                  if (gn.isContextSpecific && gn.tagNumber === 6) {
                    const url = gn.decodeString().trim();
                    if (url.length > 0) {
                      urls.push(url);
                    }
                  }
                }
              }
            }
          }
        }
      }
    } catch (e) {
      malformed = true;
    }
  }
  return new CrlUrlsResult(urls, malformed);
}
