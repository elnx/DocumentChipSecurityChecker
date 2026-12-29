// LDSSecurityObject inside EF.SOD and the ICAO data group list.

import { sameBytes } from './bytes';
import { FormatException } from './asn1';
import { HashAlgorithm } from './hash';
import { Tlv, parseUntrusted } from './tlv';

export class DataGroup {
  readonly number: number;
  readonly tag: number;
  readonly name: string;

  private constructor(number: number, tag: number, name: string) {
    this.number = number;
    this.tag = tag;
    this.name = name;
  }

  get fileId(): number {
    return 0x0100 + this.number;
  }

  static readonly ALL: DataGroup[] = [
    new DataGroup(1, 0x61, 'DG1'),
    new DataGroup(2, 0x75, 'DG2'),
    new DataGroup(3, 0x63, 'DG3'),
    new DataGroup(4, 0x76, 'DG4'),
    new DataGroup(5, 0x65, 'DG5'),
    new DataGroup(6, 0x66, 'DG6'),
    new DataGroup(7, 0x67, 'DG7'),
    new DataGroup(8, 0x68, 'DG8'),
    new DataGroup(9, 0x69, 'DG9'),
    new DataGroup(10, 0x6A, 'DG10'),
    new DataGroup(11, 0x6B, 'DG11'),
    new DataGroup(12, 0x6C, 'DG12'),
    new DataGroup(13, 0x6D, 'DG13'),
    new DataGroup(14, 0x6E, 'DG14'),
    new DataGroup(15, 0x6F, 'DG15'),
    new DataGroup(16, 0x70, 'DG16')
  ];

  static byNumber(number: number): DataGroup | null {
    if (number >= 1 && number <= 16) {
      return DataGroup.ALL[number - 1];
    }
    return null;
  }

  static byTag(tag: number): DataGroup | null {
    for (let i = 0; i < DataGroup.ALL.length; i++) {
      if (DataGroup.ALL[i].tag === tag) {
        return DataGroup.ALL[i];
      }
    }
    return null;
  }
}

export class LdsSecurityObject {
  readonly hash: HashAlgorithm;
  readonly hashes: Map<number, Uint8Array>;
  readonly ldsVersion: string | null;

  private constructor(
    hash: HashAlgorithm,
    hashes: Map<number, Uint8Array>,
    ldsVersion: string | null
  ) {
    this.hash = hash;
    this.hashes = hashes;
    this.ldsVersion = ldsVersion;
  }

  static parse(content: Uint8Array): LdsSecurityObject {
    return parseUntrusted((): LdsSecurityObject => LdsSecurityObject.parseUnchecked(content));
  }

  private static parseUnchecked(content: Uint8Array): LdsSecurityObject {
    const fields = Tlv.parse(content).children;
    if (fields.length < 3) {
      throw new FormatException('Malformed SOD');
    }
    const oid = fields[1].children[0].objectIdentifier;
    const hash = HashAlgorithm.fromObjectIdentifier(oid);
    if (hash === null) {
      throw new FormatException('Unsupported SOD hash ' + oid);
    }
    const hashes = new Map<number, Uint8Array>();
    const entries = fields[2].children;
    for (let i = 0; i < entries.length; i++) {
      const parts = entries[i].children;
      if (parts.length < 2) {
        throw new FormatException('Malformed data group hash');
      }
      hashes.set(parts[0].smallInteger, parts[1].value.slice());
    }
    let version: string | null = null;
    if (fields.length > 3 && fields[3].tag === 0x30) {
      const info = fields[3].children;
      if (info.length > 0) {
        version = info[0].text;
      }
    }
    return new LdsSecurityObject(hash, hashes, version);
  }

  dataGroups(): DataGroup[] {
    const numbers: number[] = Array.from(this.hashes.keys());
    numbers.sort((a: number, b: number): number => a - b);
    const result: DataGroup[] = [];
    for (let i = 0; i < numbers.length; i++) {
      const group = DataGroup.byNumber(numbers[i]);
      if (group !== null) {
        result.push(group);
      }
    }
    return result;
  }

  verifyDataGroupHash(group: DataGroup, dgBytes: Uint8Array): boolean {
    const expected = this.hashes.get(group.number);
    if (expected === undefined) {
      return false;
    }
    return sameBytes(this.hash.digest(dgBytes), expected);
  }
}
