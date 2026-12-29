// ICAO 9303 DG15 (Active Authentication public key) parser.

import {
  base64Encode,
  bigIntBitLength
} from './bytes';
import { Asn1Element, FormatException } from './asn1';

const OID_RSA_ENCRYPTION = '1.2.840.113549.1.1.1';
const OID_EC_PUBLIC_KEY = '1.2.840.10045.2.1';

const NAMED_CURVE_BITS = new Map<string, number>();
NAMED_CURVE_BITS.set('1.2.840.10045.3.1.7', 256);
NAMED_CURVE_BITS.set('1.3.132.0.34', 384);
NAMED_CURVE_BITS.set('1.3.132.0.35', 521);
NAMED_CURVE_BITS.set('1.3.36.3.3.2.8.1.1.7', 256);
NAMED_CURVE_BITS.set('1.3.36.3.3.2.8.1.1.11', 384);
NAMED_CURVE_BITS.set('1.3.36.3.3.2.8.1.1.13', 512);

export class Dg15PublicKeyInfo {
  readonly spkiDerBytes: Uint8Array;
  readonly algorithm: string;
  readonly keyBitLength: number | null;
  readonly rsaModulus: bigint | null;
  readonly rsaExponent: bigint | null;

  constructor(
    spkiDerBytes: Uint8Array,
    algorithm: string,
    keyBitLength: number | null,
    rsaModulus: bigint | null,
    rsaExponent: bigint | null
  ) {
    this.spkiDerBytes = spkiDerBytes;
    this.algorithm = algorithm;
    this.keyBitLength = keyBitLength;
    this.rsaModulus = rsaModulus;
    this.rsaExponent = rsaExponent;
  }

  get pem(): string {
    const b64 = base64Encode(this.spkiDerBytes);
    let out = '-----BEGIN PUBLIC KEY-----\n';
    for (let i = 0; i < b64.length; i += 64) {
      const end = i + 64 < b64.length ? i + 64 : b64.length;
      out += b64.substring(i, end) + '\n';
    }
    return out + '-----END PUBLIC KEY-----\n';
  }
}

export class Dg15Parser {
  static parse(dg15Bytes: Uint8Array): Dg15PublicKeyInfo {
    if (dg15Bytes.length === 0) {
      throw new FormatException('DG15 is empty');
    }
    const outerParsed = Asn1Element.parse(dg15Bytes);
    const outer = outerParsed.element;
    if (outerParsed.next !== dg15Bytes.length) {
      throw new FormatException('Unexpected trailing bytes in DG15');
    }
    let spkiBytes: Uint8Array;
    if (outer.tag === 0x6F) {
      spkiBytes = outer.valueBytes.slice();
    } else if (outer.isUniversal && outer.tagNumber === 16) {
      spkiBytes = outer.rawBytes.slice();
    } else {
      throw new FormatException(
        'Unexpected DG15 tag 0x' + outer.tag.toString(16)
      );
    }

    const spkiParsed = Asn1Element.parse(spkiBytes);
    const spki = spkiParsed.element;
    if (spkiParsed.next !== spkiBytes.length || !spki.isUniversal ||
      spki.tagNumber !== 16 || spki.children.length !== 2) {
      throw new FormatException('Malformed SubjectPublicKeyInfo in DG15');
    }

    const algSeq = spki.children[0];
    if (!algSeq.isUniversal || algSeq.tagNumber !== 16 || algSeq.children.length === 0 ||
      !algSeq.children[0].isUniversal || algSeq.children[0].tagNumber !== 6) {
      throw new FormatException('Malformed AlgorithmIdentifier in DG15');
    }
    const algOid = algSeq.children[0].decodeOid();

    const bitStringElem = spki.children[1];
    if (!bitStringElem.isUniversal || bitStringElem.tagNumber !== 3) {
      throw new FormatException('Missing BIT STRING public key in DG15');
    }
    const pubKeyBits = bitStringElem.decodeBitStringBytes();

    if (algOid === OID_RSA_ENCRYPTION) {
      const rsaParsed = Asn1Element.parse(pubKeyBits);
      const rsaSeq = rsaParsed.element;
      if (rsaParsed.next !== pubKeyBits.length || !rsaSeq.isUniversal ||
        rsaSeq.tagNumber !== 16 || rsaSeq.children.length !== 2 ||
        !rsaSeq.children[0].isUniversal || rsaSeq.children[0].tagNumber !== 2 ||
        !rsaSeq.children[1].isUniversal || rsaSeq.children[1].tagNumber !== 2) {
        throw new FormatException('Malformed RSAPublicKey in DG15');
      }
      const n = rsaSeq.children[0].decodeUnsignedBigInt();
      const e = rsaSeq.children[1].decodeUnsignedBigInt();
      if (n <= BigInt(1) || e <= BigInt(1)) {
        throw new FormatException('Invalid RSA parameters in DG15');
      }
      return new Dg15PublicKeyInfo(
        spki.rawBytes.slice(), 'RSA', bigIntBitLength(n), n, e
      );
    }

    if (algOid === OID_EC_PUBLIC_KEY) {
      let bits: number | null = null;
      if (algSeq.children.length >= 2 && algSeq.children[1].isUniversal &&
        algSeq.children[1].tagNumber === 6) {
        const found = NAMED_CURVE_BITS.get(algSeq.children[1].decodeOid());
        if (found !== undefined) {
          bits = found;
        }
      }
      if (bits === null && pubKeyBits.length > 1 && pubKeyBits[0] === 0x04 &&
        (pubKeyBits.length - 1) % 2 === 0) {
        bits = Math.floor((pubKeyBits.length - 1) / 2) * 8;
      }
      return new Dg15PublicKeyInfo(
        spki.rawBytes.slice(), 'ECDSA', bits, null, null
      );
    }

    return new Dg15PublicKeyInfo(spki.rawBytes.slice(), algOid, null, null, null);
  }
}
