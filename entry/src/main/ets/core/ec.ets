// Elliptic curve arithmetic for PACE, Chip Authentication and ECDSA.

import {
  bigIntBitLength,
  bigIntByteLength,
  bigIntBytes,
  modBig,
  modInverseBig,
  modPowBig,
  randomBelow,
  unsignedBigInt
} from './bytes';
import { FormatException } from './asn1';

export class EcPoint {
  readonly x: bigint;
  readonly y: bigint;

  constructor(x: bigint, y: bigint) {
    this.x = x;
    this.y = y;
  }

  equals(other: EcPoint): boolean {
    return this.x === other.x && this.y === other.y;
  }
}

class JacobianPoint {
  readonly x: bigint;
  readonly y: bigint;
  readonly z: bigint;

  constructor(x: bigint, y: bigint, z: bigint) {
    this.x = x;
    this.y = y;
    this.z = z;
  }
}

export class EcCurve {
  readonly p: bigint;
  readonly a: bigint;
  readonly b: bigint;
  readonly generator: EcPoint;
  readonly n: bigint;
  readonly h: bigint;
  readonly name: string;
  readonly objectIdentifier: string;
  readonly size: number;

  private generatorTableCache: EcPoint[] | null = null;

  constructor(
    p: bigint,
    a: bigint,
    b: bigint,
    gx: bigint,
    gy: bigint,
    n: bigint,
    h: bigint = BigInt(1),
    name: string = '',
    objectIdentifier: string = ''
  ) {
    this.p = p;
    this.a = a;
    this.b = b;
    this.generator = new EcPoint(gx, gy);
    this.n = n;
    this.h = h;
    this.name = name;
    this.objectIdentifier = objectIdentifier;
    this.size = bigIntByteLength(p);
  }

  sameAs(other: EcCurve): boolean {
    return this === other ||
      (other.p === this.p && modBig(other.a, this.p) === modBig(this.a, this.p) &&
        other.b === this.b && other.generator.equals(this.generator) && other.n === this.n);
  }

  contains(point: EcPoint): boolean {
    const x = point.x;
    const y = point.y;
    if (x < BigInt(0) || x >= this.p || y < BigInt(0) || y >= this.p) {
      return false;
    }
    const lhs = modBig(y * y, this.p);
    const rhs = modBig(modBig(x * x * x, this.p) + modBig(this.a * x, this.p) + this.b, this.p);
    return lhs === rhs;
  }

  private generatorTable(): EcPoint[] {
    if (this.generatorTableCache === null) {
      this.generatorTableCache = this.multiples(this.generator);
    }
    return this.generatorTableCache;
  }

  multiply(k: bigint, point: EcPoint): EcPoint | null {
    const isGenerator = point.equals(this.generator);
    const table = isGenerator ? this.generatorTable() : this.multiples(point);
    return this.toAffine(this.multiplyTable(k, table));
  }

  multiplyGenerator(k: bigint): EcPoint | null {
    return this.toAffine(this.multiplyTable(k, this.generatorTable()));
  }

  add(first: EcPoint, second: EcPoint): EcPoint | null {
    const firstJac = new JacobianPoint(first.x, first.y, BigInt(1));
    return this.toAffine(this.addAffine(firstJac, second.x, second.y));
  }

  encode(point: EcPoint): Uint8Array {
    const out = new Uint8Array(1 + 2 * this.size);
    out[0] = 0x04;
    out.set(bigIntBytes(point.x, this.size), 1);
    out.set(bigIntBytes(point.y, this.size), 1 + this.size);
    return out;
  }

  decode(bytes: Uint8Array): EcPoint {
    if (bytes.length === 0) {
      throw new FormatException('Empty point');
    }
    let point: EcPoint;
    if (bytes[0] === 0x04 && bytes.length === 1 + 2 * this.size) {
      const x = unsignedBigInt(bytes.subarray(1, 1 + this.size));
      const y = unsignedBigInt(bytes.subarray(1 + this.size));
      point = new EcPoint(x, y);
    } else if ((bytes[0] === 0x02 || bytes[0] === 0x03) && bytes.length === 1 + this.size) {
      const x = unsignedBigInt(bytes.subarray(1));
      const rhs = modBig(modBig(x * x * x, this.p) + modBig(this.a * x, this.p) + this.b, this.p);
      const y = this.squareRoot(rhs);
      if (y === null) {
        throw new FormatException('Not a point of the curve');
      }
      const odd = bytes[0] === 0x03;
      const yOdd = (y & BigInt(1)) === BigInt(1);
      point = new EcPoint(x, yOdd === odd ? y : modBig(this.p - y, this.p));
    } else {
      throw new FormatException('Malformed point');
    }
    if (!this.contains(point)) {
      throw new FormatException('Not a point of the curve');
    }
    return point;
  }

  generateKeyPair(): KeyPair {
    while (true) {
      const priv = randomBelow(this.n);
      const pub = this.multiplyGenerator(priv);
      if (pub !== null) {
        return new KeyPair(priv, pub);
      }
    }
  }

  private toAffine(point: JacobianPoint): EcPoint | null {
    if (point.z === BigInt(0)) {
      return null;
    }
    const zInv = modInverseBig(point.z, this.p);
    const zz = modBig(zInv * zInv, this.p);
    return new EcPoint(
      modBig(point.x * zz, this.p),
      modBig(modBig(point.y * zz, this.p) * zInv, this.p)
    );
  }

  private multiples(point: EcPoint): EcPoint[] {
    const points: JacobianPoint[] = [];
    const base = new JacobianPoint(point.x, point.y, BigInt(1));
    let multiple = base;
    for (let j = 1; j <= 15; j++) {
      points.push(multiple);
      multiple = this.addAffine(multiple, point.x, point.y);
    }
    return this.batchAffine(points);
  }

  private multiplyTable(k: bigint, table: EcPoint[]): JacobianPoint {
    if (k < BigInt(0)) {
      throw new Error('Negative scalar');
    }
    let result = new JacobianPoint(BigInt(1), BigInt(1), BigInt(0));
    let shift = (bigIntBitLength(k) + 3) & ~3;
    const fifteen = BigInt(15);
    while (shift > 0) {
      shift -= 4;
      result = this.doublePoint(this.doublePoint(this.doublePoint(this.doublePoint(result))));
      const digit = Number((k >> BigInt(shift)) & fifteen);
      if (digit !== 0) {
        const multiple = table[digit - 1];
        result = this.addAffine(result, multiple.x, multiple.y);
      }
    }
    return result;
  }

  private doublePoint(point: JacobianPoint): JacobianPoint {
    if (point.z === BigInt(0) || point.y === BigInt(0)) {
      return new JacobianPoint(BigInt(1), BigInt(1), BigInt(0));
    }
    const p = this.p;
    const x = point.x;
    const y = point.y;
    const z = point.z;
    const xx = modBig(x * x, p);
    const yy = modBig(y * y, p);
    const yyyy = modBig(yy * yy, p);
    const zz = modBig(z * z, p);
    const two = BigInt(2);
    const three = BigInt(3);
    const eight = BigInt(8);
    const s = modBig(two * modBig((x + yy) * (x + yy) - xx - yyyy, p), p);
    const m = modBig(three * xx + this.a * modBig(zz * zz, p), p);
    const x3 = modBig(m * m - two * s, p);
    const y3 = modBig(m * (s - x3) - eight * yyyy, p);
    const z3 = modBig((y + z) * (y + z) - yy - zz, p);
    return new JacobianPoint(x3, y3, z3);
  }

  private addAffine(point: JacobianPoint, x2: bigint, y2: bigint): JacobianPoint {
    const p = this.p;
    if (point.z === BigInt(0)) {
      return new JacobianPoint(x2, y2, BigInt(1));
    }
    const x1 = point.x;
    const y1 = point.y;
    const z1 = point.z;
    const z1z1 = modBig(z1 * z1, p);
    const u2 = modBig(x2 * z1z1, p);
    const s2 = modBig(modBig(y2 * z1, p) * z1z1, p);
    const diff = modBig(u2 - x1, p);
    const r = modBig(BigInt(2) * (s2 - y1), p);
    if (diff === BigInt(0)) {
      if (r === BigInt(0)) {
        return this.doublePoint(point);
      }
      return new JacobianPoint(BigInt(1), BigInt(1), BigInt(0));
    }
    const hh = modBig(diff * diff, p);
    const i = modBig(BigInt(4) * hh, p);
    const j = modBig(diff * i, p);
    const v = modBig(x1 * i, p);
    const x3 = modBig(r * r - j - BigInt(2) * v, p);
    const y3 = modBig(r * (v - x3) - BigInt(2) * y1 * j, p);
    const z3 = modBig((z1 + diff) * (z1 + diff) - z1z1 - hh, p);
    return new JacobianPoint(x3, y3, z3);
  }

  private batchAffine(points: JacobianPoint[]): EcPoint[] {
    const p = this.p;
    const prefix: bigint[] = [];
    let product = BigInt(1);
    for (let i = 0; i < points.length; i++) {
      prefix.push(product);
      product = modBig(product * points[i].z, p);
    }
    if (product === BigInt(0)) {
      throw new FormatException('Point of small order');
    }
    let inverse = modInverseBig(product, p);
    const result: EcPoint[] = new Array<EcPoint>(points.length);
    for (let i = points.length - 1; i >= 0; i--) {
      const x = points[i].x;
      const y = points[i].y;
      const z = points[i].z;
      const zInv = modBig(inverse * prefix[i], p);
      inverse = modBig(inverse * z, p);
      const zz = modBig(zInv * zInv, p);
      result[i] = new EcPoint(
        modBig(x * zz, p),
        modBig(modBig(y * zz, p) * zInv, p)
      );
    }
    return result;
  }

  private squareRoot(value: bigint): bigint | null {
    if (value === BigInt(0)) {
      return BigInt(0);
    }
    const one = BigInt(1);
    const pMinusOne = this.p - one;
    if (modPowBig(value, pMinusOne >> BigInt(1), this.p) !== one) {
      return null;
    }
    if (modBig(this.p, BigInt(4)) === BigInt(3)) {
      return modPowBig(value, (this.p + one) >> BigInt(2), this.p);
    }
    let q = pMinusOne;
    let s = 0;
    while ((q & one) === BigInt(0)) {
      q >>= BigInt(1);
      s++;
    }
    let z = BigInt(2);
    while (modPowBig(z, pMinusOne >> BigInt(1), this.p) !== pMinusOne) {
      z += one;
      if (z > BigInt(1000)) {
        return null;
      }
    }
    let m = s;
    let c = modPowBig(z, q, this.p);
    let t = modPowBig(value, q, this.p);
    let r = modPowBig(value, (q + one) >> BigInt(1), this.p);
    while (t !== one) {
      let i = 0;
      let t2 = t;
      while (t2 !== one) {
        t2 = modBig(t2 * t2, this.p);
        i++;
        if (i >= m) {
          return null;
        }
      }
      const bb = modPowBig(c, one << BigInt(m - i - 1), this.p);
      m = i;
      c = modBig(bb * bb, this.p);
      t = modBig(t * c, this.p);
      r = modBig(r * bb, this.p);
    }
    return r;
  }
}

export class KeyPair {
  readonly privateKey: bigint;
  readonly publicPoint: EcPoint;

  constructor(privateKey: bigint, publicPoint: EcPoint) {
    this.privateKey = privateKey;
    this.publicPoint = publicPoint;
  }
}

export function isProbablePrime(n: bigint): boolean {
  const bases: number[] = [2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37];
  if (n < BigInt(2)) {
    return false;
  }
  for (let i = 0; i < bases.length; i++) {
    const b = BigInt(bases[i]);
    if (n === b) {
      return true;
    }
    if (n % b === BigInt(0)) {
      return false;
    }
  }
  const nMinusOne = n - BigInt(1);
  let d = nMinusOne;
  let r = 0;
  while ((d & BigInt(1)) === BigInt(0)) {
    d >>= BigInt(1);
    r++;
  }
  for (let i = 0; i < bases.length; i++) {
    let x = modPowBig(BigInt(bases[i]), d, n);
    if (x === BigInt(1) || x === nMinusOne) {
      continue;
    }
    let composite = true;
    for (let k = 1; k < r; k++) {
      x = modBig(x * x, n);
      if (x === nMinusOne) {
        composite = false;
        break;
      }
    }
    if (composite) {
      return false;
    }
  }
  return true;
}
