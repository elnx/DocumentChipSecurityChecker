// SubjectPublicKeyInfo parsing for RSA, EC and DH keys.

import { bigIntBitLength, unsignedBigInt } from './bytes';
import { FormatException } from './asn1';
import { EcCurve, EcPoint, isProbablePrime } from './ec';
import { DhGroup } from './dh';
import { namedCurves, modp1024, modp2048Q224, modp2048Q256 } from './named_params';
import { Tlv, parseUntrusted } from './tlv';

export enum PublicKeyKind {
  RSA,
  EC,
  DH
}

export class PublicKey {
  readonly kind: PublicKeyKind;
  readonly rsaModulus: bigint;
  readonly rsaExponent: bigint;
  readonly ecCurve: EcCurve | null;
  readonly ecPoint: EcPoint | null;
  readonly dhGroup: DhGroup | null;
  readonly dhY: bigint;

  private constructor(
    kind: PublicKeyKind,
    rsaModulus: bigint,
    rsaExponent: bigint,
    ecCurve: EcCurve | null,
    ecPoint: EcPoint | null,
    dhGroup: DhGroup | null,
    dhY: bigint
  ) {
    this.kind = kind;
    this.rsaModulus = rsaModulus;
    this.rsaExponent = rsaExponent;
    this.ecCurve = ecCurve;
    this.ecPoint = ecPoint;
    this.dhGroup = dhGroup;
    this.dhY = dhY;
  }

  static parse(info: Uint8Array): PublicKey {
    return PublicKey.fromTlv(Tlv.parse(info));
  }

  static fromTlv(info: Tlv): PublicKey {
    return parseUntrusted((): PublicKey => PublicKey.fromTlvUnchecked(info));
  }

  private static fromTlvUnchecked(info: Tlv): PublicKey {
    const parts = info.children;
    if (info.tag !== 0x30 || parts.length !== 2) {
      throw new FormatException('Not a SubjectPublicKeyInfo');
    }
    const algorithm = parts[0].children;
    if (algorithm.length === 0) {
      throw new FormatException('No key algorithm');
    }
    const key = parts[1].bitString;
    const parameters = algorithm.length > 1 ? algorithm[1] : null;
    const oid = algorithm[0].objectIdentifier;
    if (oid === '1.2.840.113549.1.1.1' || oid === '1.2.840.113549.1.1.10') {
      const numbers = Tlv.parse(key).children;
      if (numbers.length < 2) {
        throw new FormatException('Not an RSA key');
      }
      return PublicKey.rsa(numbers[0].integer, numbers[1].integer);
    }
    if (oid === '1.2.840.10045.2.1') {
      if (parameters === null) {
        throw new FormatException('EC key without parameters');
      }
      const curve = ecParameters(parameters);
      return PublicKey.ec(curve, curve.decode(key));
    }
    if (oid === '1.2.840.10046.2.1' || oid === '1.2.840.113549.1.3.1') {
      if (parameters === null) {
        throw new FormatException('DH key without parameters');
      }
      const group = dhParameters(parameters);
      const y = Tlv.parse(key).integer;
      if (!group.accepts(y)) {
        throw new FormatException('Invalid DH key');
      }
      return PublicKey.dh(group, y);
    }
    throw new FormatException('Unsupported key algorithm ' + oid);
  }

  static rsa(modulus: bigint, exponent: bigint): PublicKey {
    if (bigIntBitLength(modulus) < 1024 || exponent <= BigInt(1)) {
      throw new FormatException('RSA key too weak');
    }
    if (bigIntBitLength(modulus) > 8192 || exponent >= modulus) {
      throw new FormatException('RSA key out of range');
    }
    return new PublicKey(PublicKeyKind.RSA, modulus, exponent, null, null, null, BigInt(0));
  }

  static ec(curve: EcCurve, point: EcPoint): PublicKey {
    return new PublicKey(PublicKeyKind.EC, BigInt(0), BigInt(0), curve, point, null, BigInt(0));
  }

  static dh(group: DhGroup, y: bigint): PublicKey {
    return new PublicKey(PublicKeyKind.DH, BigInt(0), BigInt(0), null, null, group, y);
  }

  get rsaSize(): number {
    return (bigIntBitLength(this.rsaModulus) + 7) >> 3;
  }
}

export function ecParameters(parameters: Tlv): EcCurve {
  if (parameters.tag === 0x06) {
    const oid = parameters.objectIdentifier;
    const curves = namedCurves();
    const named = curves.get(oid);
    if (named === undefined) {
      throw new FormatException('Unsupported named curve ' + oid);
    }
    return named;
  }
  const fields = parameters.children;
  if (parameters.tag !== 0x30 || fields.length < 5) {
    throw new FormatException('Malformed EC parameters');
  }
  const field = fields[1].children;
  if (field.length !== 2 || field[0].objectIdentifier !== '1.2.840.10045.1.1') {
    throw new FormatException('Only prime field curves are supported');
  }
  const p = field[1].integer;
  const coefficients = fields[2].children;
  if (coefficients.length < 2) {
    throw new FormatException('Malformed EC parameters');
  }
  const a = unsignedBigInt(coefficients[0].value);
  const b = unsignedBigInt(coefficients[1].value);
  const n = fields[4].integer;
  const h = fields.length > 5 ? fields[5].integer : BigInt(1);
  if (bigIntBitLength(p) < 160 || bigIntBitLength(p) > 521 ||
    bigIntBitLength(n) > bigIntBitLength(p) + 1 || n < BigInt(2) ||
    h < BigInt(1) || bigIntBitLength(h) > 16 || a >= p || b >= p ||
    !isProbablePrime(p) || !isProbablePrime(n)) {
    throw new FormatException('Unsupported EC parameters');
  }
  const base = fields[3].value;
  const provisional = new EcCurve(p, a, b, BigInt(0), BigInt(0), n, h);
  const g = provisional.decode(base);
  const explicit = new EcCurve(p, a, b, g.x, g.y, n, h);
  const curves = namedCurves();
  const values = Array.from(curves.values());
  for (let i = 0; i < values.length; i++) {
    if (values[i].sameAs(explicit)) {
      return values[i];
    }
  }
  return explicit;
}

export function dhParameters(parameters: Tlv): DhGroup {
  const numbers = parameters.children;
  if (parameters.tag !== 0x30 || numbers.length < 2) {
    throw new FormatException('Malformed DH parameters');
  }
  const p = numbers[0].integer;
  const g = numbers[1].integer;
  const q = numbers.length > 2 && numbers[2].tag === 0x02 ? numbers[2].integer : null;
  const groups = [modp1024(), modp2048Q224(), modp2048Q256()];
  for (let i = 0; i < groups.length; i++) {
    if (groups[i].p === p && groups[i].g === g) {
      return groups[i];
    }
  }
  if (bigIntBitLength(p) < 1024 || bigIntBitLength(p) > 4096 ||
    g <= BigInt(1) || g >= p || !isProbablePrime(p)) {
    throw new FormatException('Unsupported DH parameters');
  }
  const order = q !== null && bigIntBitLength(q) > 64 ? q : null;
  return new DhGroup(p, g, order);
}
