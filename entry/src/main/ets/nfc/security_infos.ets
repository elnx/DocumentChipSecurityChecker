// EF.CardAccess / EF.CardSecurity SecurityInfos parsing.

import { SymmetricCipher } from '../core/cipher';
import { DomainParameters, standardizedDomainParameters } from '../core/named_params';
import { ecParameters, dhParameters, PublicKey } from '../core/public_key';
import { FormatException } from '../core/asn1';
import { Tlv, parseUntrusted } from '../core/tlv';

const BSI = '0.4.0.127.0.7.2.2';
export const PACE_PREFIX = BSI + '.4';
export const CHIP_AUTHENTICATION_PREFIX = BSI + '.3';
export const ACTIVE_AUTHENTICATION_OID = '2.23.136.1.1.5';

export enum PaceMapping {
  GENERIC,
  INTEGRATED,
  CHIP_AUTHENTICATION
}

function cipherOf(oid: string): SymmetricCipher | null {
  const parts = oid.split('.');
  const last = parts[parts.length - 1];
  if (last === '1') {
    return SymmetricCipher.TRIPLE_DES;
  }
  if (last === '2') {
    return SymmetricCipher.AES_128;
  }
  if (last === '3') {
    return SymmetricCipher.AES_192;
  }
  if (last === '4') {
    return SymmetricCipher.AES_256;
  }
  return null;
}

export class PaceInfo {
  readonly objectIdentifier: string;
  readonly version: number;
  readonly parameterId: number | null;

  constructor(objectIdentifier: string, version: number, parameterId: number | null) {
    this.objectIdentifier = objectIdentifier;
    this.version = version;
    this.parameterId = parameterId;
  }

  get kind(): number | null {
    if (!this.objectIdentifier.startsWith(PACE_PREFIX + '.')) {
      return null;
    }
    const parts = this.objectIdentifier.substring(PACE_PREFIX.length).split('.');
    if (parts.length !== 3) {
      return null;
    }
    const parsed = parseInt(parts[1], 10);
    return isNaN(parsed) ? null : parsed;
  }

  get isElliptic(): boolean {
    const kind = this.kind;
    return kind === 2 || kind === 4 || kind === 6;
  }

  get mapping(): PaceMapping | null {
    const kind = this.kind;
    if (kind === 1 || kind === 2) {
      return PaceMapping.GENERIC;
    }
    if (kind === 3 || kind === 4) {
      return PaceMapping.INTEGRATED;
    }
    if (kind === 6) {
      return PaceMapping.CHIP_AUTHENTICATION;
    }
    return null;
  }

  get cipher(): SymmetricCipher | null {
    return cipherOf(this.objectIdentifier);
  }

  get isSupported(): boolean {
    const c = this.cipher;
    const m = this.mapping;
    if (this.version !== 2 || c === null || m === null) {
      return false;
    }
    if (m === PaceMapping.INTEGRATED) {
      return false;
    }
    if (m === PaceMapping.CHIP_AUTHENTICATION && !c.isAes) {
      return false;
    }
    return true;
  }
}

export class ChipAuthenticationInfo {
  readonly objectIdentifier: string;
  readonly version: number;
  readonly keyId: number | null;

  constructor(objectIdentifier: string, version: number, keyId: number | null) {
    this.objectIdentifier = objectIdentifier;
    this.version = version;
    this.keyId = keyId;
  }

  get cipher(): SymmetricCipher | null {
    return cipherOf(this.objectIdentifier);
  }
}

export class ChipAuthenticationPublicKey {
  readonly publicKey: PublicKey;
  readonly keyId: number | null;

  constructor(publicKey: PublicKey, keyId: number | null) {
    this.publicKey = publicKey;
    this.keyId = keyId;
  }
}

export class SecurityInfos {
  readonly pace: PaceInfo[];
  readonly domains: Map<number, DomainParameters>;
  readonly singleDomain: DomainParameters | null;
  readonly chipAuthentication: ChipAuthenticationInfo[];
  readonly chipAuthenticationKeys: ChipAuthenticationPublicKey[];
  readonly activeAuthenticationSignature: string | null;

  private constructor(
    pace: PaceInfo[],
    domains: Map<number, DomainParameters>,
    singleDomain: DomainParameters | null,
    chipAuthentication: ChipAuthenticationInfo[],
    chipAuthenticationKeys: ChipAuthenticationPublicKey[],
    activeAuthenticationSignature: string | null
  ) {
    this.pace = pace;
    this.domains = domains;
    this.singleDomain = singleDomain;
    this.chipAuthentication = chipAuthentication;
    this.chipAuthenticationKeys = chipAuthenticationKeys;
    this.activeAuthenticationSignature = activeAuthenticationSignature;
  }

  static parse(bytes: Uint8Array): SecurityInfos {
    return parseUntrusted((): SecurityInfos => SecurityInfos.parseUnchecked(bytes));
  }

  private static parseUnchecked(bytes: Uint8Array): SecurityInfos {
    const set = Tlv.parse(bytes);
    if (set.tag !== 0x31) {
      throw new FormatException('Not a SecurityInfos');
    }
    const pace: PaceInfo[] = [];
    const domains = new Map<number, DomainParameters>();
    let singleDomain: DomainParameters | null = null;
    const chip: ChipAuthenticationInfo[] = [];
    const keys: ChipAuthenticationPublicKey[] = [];
    let activeSignature: string | null = null;

    const infos = set.children;
    for (let i = 0; i < infos.length; i++) {
      const info = infos[i];
      const fields = info.children;
      if (info.tag !== 0x30 || fields.length === 0 || fields[0].tag !== 0x06) {
        continue;
      }
      const oid = fields[0].objectIdentifier;
      const optionalInteger = (index: number): number | null => {
        if (fields.length > index && fields[index].tag === 0x02) {
          return fields[index].smallInteger;
        }
        return null;
      };

      if (oid.startsWith(PACE_PREFIX + '.') && oid.split('.').length === 11) {
        const version = optionalInteger(1);
        pace.push(new PaceInfo(oid, version === null ? 0 : version, optionalInteger(2)));
      } else if (oid.startsWith(PACE_PREFIX + '.') && fields.length > 1) {
        const algorithm = fields[1].children;
        if (algorithm.length < 2) {
          continue;
        }
        let parameters: DomainParameters;
        if (algorithm[0].objectIdentifier === '1.2.840.10045.2.1') {
          parameters = DomainParameters.fromCurve(ecParameters(algorithm[1]));
        } else {
          parameters = DomainParameters.fromGroup(dhParameters(algorithm[1]));
        }
        const id = optionalInteger(2);
        if (id === null) {
          singleDomain = parameters;
        } else {
          domains.set(id, parameters);
        }
      } else if (oid.startsWith(CHIP_AUTHENTICATION_PREFIX + '.') &&
        oid.split('.').length === 11) {
        const version = optionalInteger(1);
        chip.push(new ChipAuthenticationInfo(
          oid, version === null ? 0 : version, optionalInteger(2)
        ));
      } else if (oid.startsWith(BSI + '.1.') && fields.length > 1) {
        keys.push(new ChipAuthenticationPublicKey(
          PublicKey.fromTlv(fields[1]), optionalInteger(2)
        ));
      } else if (oid === ACTIVE_AUTHENTICATION_OID && fields.length > 2) {
        activeSignature = fields[2].objectIdentifier;
      }
    }
    return new SecurityInfos(pace, domains, singleDomain, chip, keys, activeSignature);
  }

  domainParametersOf(info: PaceInfo): DomainParameters | null {
    const id = info.parameterId;
    if (id !== null) {
      const own = this.domains.get(id);
      if (own !== undefined) {
        return own;
      }
      const standardized = standardizedDomainParameters().get(id);
      return standardized !== undefined ? standardized : null;
    }
    if (this.singleDomain !== null) {
      return this.singleDomain;
    }
    if (this.domains.size === 1) {
      const values = Array.from(this.domains.values());
      return values[0];
    }
    return null;
  }

  get preferredPace(): PaceInfo | null {
    let best: PaceInfo | null = null;
    for (let i = 0; i < this.pace.length; i++) {
      const info = this.pace[i];
      if (!info.isSupported || this.domainParametersOf(info) === null) {
        continue;
      }
      if (best === null || rankPace(info) > rankPace(best)) {
        best = info;
      }
    }
    return best;
  }
}

function rankPace(info: PaceInfo): number {
  const mapping = info.mapping === PaceMapping.CHIP_AUTHENTICATION ? 8 : 0;
  const elliptic = info.isElliptic ? 4 : 0;
  const c = info.cipher;
  const aes = c !== null && c.isAes ? 2 : 0;
  return mapping + elliptic + aes;
}
