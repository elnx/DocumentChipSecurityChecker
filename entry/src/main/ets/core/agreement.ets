// Key agreement over an elliptic curve or a Diffie-Hellman group.

import {
  bigIntBytes,
  concatBytes,
  modBig,
  modPowBig,
  unsignedBigInt
} from './bytes';
import { FormatException } from './asn1';
import { EcCurve, EcPoint } from './ec';
import { DhGroup } from './dh';
import { DomainParameters } from './named_params';
import { tlv, derObjectIdentifier } from './tlv';

export class Agreement {
  readonly curve: EcCurve | null;
  readonly group: DhGroup | null;

  private constructor(curve: EcCurve | null, group: DhGroup | null) {
    this.curve = curve;
    this.group = group;
  }

  static over(parameters: DomainParameters): Agreement {
    if (parameters.curve !== null) {
      return new Agreement(parameters.curve, null);
    }
    if (parameters.group !== null) {
      return new Agreement(null, parameters.group);
    }
    throw new Error('No domain parameters');
  }

  get publicKeyTag(): number {
    return this.curve !== null ? 0x86 : 0x84;
  }

  generateKeyPair(): AgreementKeyPair {
    if (this.curve !== null) {
      const pair = this.curve.generateKeyPair();
      return new AgreementKeyPair(pair.privateKey, this.curve.encode(pair.publicPoint));
    }
    const group = this.group!;
    const pair = group.generateKeyPair();
    return new AgreementKeyPair(pair.privateKey, group.encode(pair.publicValue));
  }

  publicKey(privateKey: bigint): Uint8Array {
    if (this.curve !== null) {
      const point = this.curve.multiplyGenerator(privateKey);
      if (point === null) {
        throw new FormatException('Point at infinity');
      }
      return this.curve.encode(point);
    }
    const group = this.group!;
    return group.encode(modPowBig(group.g, privateKey, group.p));
  }

  sharedSecret(privateKey: bigint, peer: Uint8Array): Uint8Array {
    if (this.curve !== null) {
      const shared = this.sharedPoint(privateKey, peer);
      return bigIntBytes(shared.x, this.curve.size);
    }
    const group = this.group!;
    return group.encode(this.sharedDh(privateKey, peer));
  }

  private sharedPoint(privateKey: bigint, peer: Uint8Array): EcPoint {
    const curve = this.curve!;
    const point = curve.decode(peer);
    const shared = curve.multiply(privateKey * curve.h, point);
    if (shared === null) {
      throw new FormatException('Degenerate key');
    }
    return shared;
  }

  private sharedDh(privateKey: bigint, peer: Uint8Array): bigint {
    const group = this.group!;
    const y = unsignedBigInt(peer);
    if (!group.accepts(y)) {
      throw new FormatException('Invalid DH key');
    }
    return modPowBig(y, privateKey, group.p);
  }

  mapGeneric(nonce: bigint, privateKey: bigint, peer: Uint8Array): Agreement {
    if (this.curve !== null) {
      const curve = this.curve!;
      const h = this.sharedPoint(privateKey, peer);
      const s = curve.multiplyGenerator(nonce % curve.n);
      let g: EcPoint | null = h;
      if (s !== null) {
        g = curve.add(s, h);
      }
      if (g === null) {
        throw new FormatException('Degenerate mapping');
      }
      const mapped = new EcCurve(
        curve.p, curve.a, curve.b, g.x, g.y, curve.n, curve.h
      );
      return Agreement.over(DomainParameters.fromCurve(mapped));
    }
    const group = this.group!;
    const h = this.sharedDh(privateKey, peer);
    const g = modBig(modPowBig(group.g, nonce, group.p) * h, group.p);
    if (g <= BigInt(1)) {
      throw new FormatException('Degenerate mapping');
    }
    return Agreement.over(DomainParameters.fromGroup(new DhGroup(group.p, g, group.q)));
  }

  publicKeyDataObject(oid: string, key: Uint8Array): Uint8Array {
    return tlv(0x7F49, concatBytes([
      derObjectIdentifier(oid),
      tlv(this.publicKeyTag, key)
    ]));
  }
}

export class AgreementKeyPair {
  readonly privateKey: bigint;
  readonly publicKey: Uint8Array;

  constructor(privateKey: bigint, publicKey: Uint8Array) {
    this.privateKey = privateKey;
    this.publicKey = publicKey;
  }
}
