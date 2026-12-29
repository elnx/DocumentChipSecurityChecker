// Optional compact offline database of ICAO PKD RSA moduli (binary "PKDM").

import { gcdBig, unsignedBigInt } from './bytes';
import { FormatException } from './asn1';

export class GcdParallelResult {
  readonly sharedPrime: bigint | null;
  readonly checked: number;

  constructor(sharedPrime: bigint | null, checked: number) {
    this.sharedPrime = sharedPrime;
    this.checked = checked;
  }
}

export class PkdModuliDatabase {
  readonly moduli: bigint[];

  constructor(moduli: bigint[]) {
    this.moduli = moduli;
  }

  static readCount(bytes: Uint8Array): number {
    if (bytes.length < 8 || bytes[0] !== 0x50 || bytes[1] !== 0x4B ||
      bytes[2] !== 0x44 || bytes[3] !== 0x4D) {
      return 0;
    }
    return ((bytes[4] << 24) | (bytes[5] << 16) | (bytes[6] << 8) | bytes[7]) >>> 0;
  }

  static fromBytes(bytes: Uint8Array): PkdModuliDatabase {
    if (bytes.length < 8) {
      throw new FormatException('Truncated PKD moduli header');
    }
    if (bytes[0] !== 0x50 || bytes[1] !== 0x4B || bytes[2] !== 0x44 || bytes[3] !== 0x4D) {
      throw new FormatException('Invalid PKD moduli magic header');
    }
    const count = PkdModuliDatabase.readCount(bytes);
    const result: bigint[] = [];
    let offset = 8;
    for (let i = 0; i < count; i++) {
      if (offset + 2 > bytes.length) {
        throw new FormatException('Truncated PKD modulus length');
      }
      const len = (bytes[offset] << 8) | bytes[offset + 1];
      offset += 2;
      if (offset + len > bytes.length) {
        throw new FormatException('Truncated PKD modulus payload');
      }
      result.push(unsignedBigInt(bytes.subarray(offset, offset + len)));
      offset += len;
    }
    return new PkdModuliDatabase(result);
  }

  static async checkGcdParallel(
    target: bigint,
    bytes: Uint8Array,
    workers: number = 4
  ): Promise<GcdParallelResult> {
    if (target <= BigInt(1) || bytes.length < 8) {
      return new GcdParallelResult(null, 0);
    }
    const total = PkdModuliDatabase.readCount(bytes);
    if (total === 0) {
      return new GcdParallelResult(null, 0);
    }
    const count = workers < 1 ? 1 : (workers > 8 ? 8 : workers);
    const perWorker = Math.ceil(total / count);
    let offset = 8;
    let chunkStart = offset;
    let chunkCount = 0;
    let checked = 0;
    let found: bigint | null = null;
    for (let i = 0; i < total; i++) {
      if (offset + 2 > bytes.length) {
        throw new FormatException('Truncated PKD modulus length');
      }
      const len = (bytes[offset] << 8) | bytes[offset + 1];
      offset += 2 + len;
      if (offset > bytes.length) {
        throw new FormatException('Truncated PKD modulus payload');
      }
      chunkCount++;
      if (chunkCount === perWorker || i === total - 1) {
        let pos = chunkStart;
        for (let j = 0; j < chunkCount; j++) {
          const l = (bytes[pos] << 8) | bytes[pos + 1];
          pos += 2;
          const m = unsignedBigInt(bytes.subarray(pos, pos + l));
          pos += l;
          if (m <= BigInt(1) || m === target) {
            continue;
          }
          checked++;
          const g = gcdBig(target, m);
          if (g > BigInt(1) && g < target) {
            found = g;
            return new GcdParallelResult(found, checked);
          }
        }
        chunkStart = offset;
        chunkCount = 0;
        await new Promise<void>((resolve: () => void) => {
          setTimeout(resolve, 0);
        });
      }
    }
    return new GcdParallelResult(found, checked);
  }
}
