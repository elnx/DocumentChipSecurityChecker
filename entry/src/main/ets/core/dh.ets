// Diffie-Hellman groups for PACE and Chip Authentication.

import {
  bigIntByteLength,
  bigIntBytes,
  modPowBig,
  randomBelow
} from './bytes';

export class DhGroup {
  readonly p: bigint;
  readonly g: bigint;
  readonly q: bigint | null;
  readonly name: string;
  readonly size: number;

  constructor(p: bigint, g: bigint, q: bigint | null = null, name: string = '') {
    this.p = p;
    this.g = g;
    this.q = q;
    this.name = name;
    this.size = bigIntByteLength(p);
  }

  sameAs(other: DhGroup): boolean {
    return this === other || (other.p === this.p && other.g === this.g);
  }

  accepts(key: bigint): boolean {
    if (key <= BigInt(1) || key >= this.p - BigInt(1)) {
      return false;
    }
    if (this.q === null) {
      return true;
    }
    return modPowBig(key, this.q, this.p) === BigInt(1);
  }

  encode(key: bigint): Uint8Array {
    return bigIntBytes(key, this.size);
  }

  generateKeyPair(): DhKeyPair {
    const limit = this.q !== null ? this.q : this.p - BigInt(1);
    const priv = randomBelow(limit);
    return new DhKeyPair(priv, modPowBig(this.g, priv, this.p));
  }
}

export class DhKeyPair {
  readonly privateKey: bigint;
  readonly publicValue: bigint;

  constructor(privateKey: bigint, publicValue: bigint) {
    this.privateKey = privateKey;
    this.publicValue = publicValue;
  }
}
