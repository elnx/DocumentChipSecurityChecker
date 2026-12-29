// Symmetric ciphers of ICAO 9303: AES-CBC + CMAC, 3DES-CBC + retail MAC.

import { concatBytes, intToBytes, xorBytes } from './bytes';
import { HashAlgorithm } from './hash';

export enum SymmetricCipherType {
  TRIPLE_DES,
  AES_128,
  AES_192,
  AES_256
}

export class SymmetricCipher {
  static readonly TRIPLE_DES = new SymmetricCipher(SymmetricCipherType.TRIPLE_DES, 16, 8);
  static readonly AES_128 = new SymmetricCipher(SymmetricCipherType.AES_128, 16, 16);
  static readonly AES_192 = new SymmetricCipher(SymmetricCipherType.AES_192, 24, 16);
  static readonly AES_256 = new SymmetricCipher(SymmetricCipherType.AES_256, 32, 16);

  readonly type: SymmetricCipherType;
  readonly keyLength: number;
  readonly blockSize: number;

  private constructor(type: SymmetricCipherType, keyLength: number, blockSize: number) {
    this.type = type;
    this.keyLength = keyLength;
    this.blockSize = blockSize;
  }

  get isAes(): boolean {
    return this.type !== SymmetricCipherType.TRIPLE_DES;
  }

  deriveKey(secret: Uint8Array, counter: number): Uint8Array {
    const input = concatBytes([secret, intToBytes(counter, 4)]);
    const hash = this.keyLength <= 16 ? HashAlgorithm.SHA1 : HashAlgorithm.SHA256;
    const digest = hash.digest(input);
    return digest.slice(0, this.keyLength);
  }

  encrypt(key: Uint8Array, data: Uint8Array, iv?: Uint8Array): Uint8Array {
    return this.cbc(key, data, iv, true);
  }

  decrypt(key: Uint8Array, data: Uint8Array, iv?: Uint8Array): Uint8Array {
    return this.cbc(key, data, iv, false);
  }

  encryptBlock(key: Uint8Array, block: Uint8Array): Uint8Array {
    if (this.isAes) {
      const aes = new AesCipher(key);
      return aes.encryptBlock(block);
    }
    const des = new Des3Cipher(key);
    return des.encryptBlock(block);
  }

  decryptBlock(key: Uint8Array, block: Uint8Array): Uint8Array {
    if (this.isAes) {
      const aes = new AesCipher(key);
      return aes.decryptBlock(block);
    }
    const des = new Des3Cipher(key);
    return des.decryptBlock(block);
  }

  macPadded(key: Uint8Array, data: Uint8Array): Uint8Array {
    return this.mac(key, padIso9797(data, this.blockSize));
  }

  authenticationToken(key: Uint8Array, data: Uint8Array): Uint8Array {
    return this.isAes ? this.mac(key, data) : this.macPadded(key, data);
  }

  private mac(key: Uint8Array, data: Uint8Array): Uint8Array {
    if (this.isAes) {
      const cmac = aesCmac(key, data);
      return cmac.slice(0, 8);
    }
    if (data.length % 8 !== 0) {
      throw new Error('Retail MAC data is not padded');
    }
    const first = key.slice(0, 8);
    const singleKey = new Uint8Array(8);
    singleKey.set(first, 0);
    const single = new DesCipher(singleKey);
    const triple = new Des3Cipher(key);
    let state = new Uint8Array(8);
    for (let offset = 0; offset < data.length; offset += 8) {
      const block = xorBytes(state, data.slice(offset, offset + 8));
      if (offset + 8 < data.length) {
        state = single.encryptBlock(block);
      } else {
        state = triple.encryptBlock(block);
      }
    }
    return state;
  }

  private cbc(key: Uint8Array, data: Uint8Array, iv: Uint8Array | undefined, encrypt: boolean): Uint8Array {
    const blockSize = this.blockSize;
    if (data.length % blockSize !== 0) {
      throw new Error('Data is not padded to block size');
    }
    const out = new Uint8Array(data.length);
    let chain = new Uint8Array(blockSize);
    if (iv !== undefined) {
      chain.set(iv, 0);
    }
    for (let offset = 0; offset < data.length; offset += blockSize) {
      const block = data.slice(offset, offset + blockSize);
      if (encrypt) {
        const input = xorBytes(chain, block);
        chain = this.encryptBlock(key, input);
        out.set(chain, offset);
      } else {
        const decrypted = this.decryptBlock(key, block);
        out.set(xorBytes(chain, decrypted), offset);
        chain = block;
      }
    }
    return out;
  }
}

// ISO 9797-1 method 2 padding: 80 then zeros.
export function padIso9797(data: Uint8Array, blockSize: number): Uint8Array {
  const length = (Math.floor(data.length / blockSize) + 1) * blockSize;
  const out = new Uint8Array(length);
  out.set(data, 0);
  out[data.length] = 0x80;
  return out;
}

export function unpadIso9797(data: Uint8Array): Uint8Array {
  let end = data.length - 1;
  while (end >= 0 && data[end] === 0) {
    end--;
  }
  if (end < 0 || data[end] !== 0x80) {
    throw new Error('Bad padding');
  }
  return data.slice(0, end);
}

// --- DES ---

const DES_IP: number[] = [
  58, 50, 42, 34, 26, 18, 10, 2, 60, 52, 44, 36, 28, 20, 12, 4,
  62, 54, 46, 38, 30, 22, 14, 6, 64, 56, 48, 40, 32, 24, 16, 8,
  57, 49, 41, 33, 25, 17, 9, 1, 59, 51, 43, 35, 27, 19, 11, 3,
  61, 53, 45, 37, 29, 21, 13, 5, 63, 55, 47, 39, 31, 23, 15, 7
];

const DES_FP: number[] = [
  40, 8, 48, 16, 56, 24, 64, 32, 39, 7, 47, 15, 55, 23, 63, 31,
  38, 6, 46, 14, 54, 22, 62, 30, 37, 5, 45, 13, 53, 21, 61, 29,
  36, 4, 44, 12, 52, 20, 60, 28, 35, 3, 43, 11, 51, 19, 59, 27,
  34, 2, 42, 10, 50, 18, 58, 26, 33, 1, 41, 9, 49, 17, 57, 25
];

const DES_E: number[] = [
  32, 1, 2, 3, 4, 5, 4, 5, 6, 7, 8, 9, 8, 9, 10, 11, 12, 13,
  12, 13, 14, 15, 16, 17, 16, 17, 18, 19, 20, 21, 20, 21, 22, 23, 24, 25,
  24, 25, 26, 27, 28, 29, 28, 29, 30, 31, 32, 1
];

const DES_P: number[] = [
  16, 7, 20, 21, 29, 12, 28, 17, 1, 15, 23, 26, 5, 18, 31, 10,
  2, 8, 24, 14, 32, 27, 3, 9, 19, 13, 30, 6, 22, 11, 4, 25
];

const DES_PC1: number[] = [
  57, 49, 41, 33, 25, 17, 9, 1, 58, 50, 42, 34, 26, 18,
  10, 2, 59, 51, 43, 35, 27, 19, 11, 3, 60, 52, 44, 36,
  63, 55, 47, 39, 31, 23, 15, 7, 62, 54, 46, 38, 30, 22,
  14, 6, 61, 53, 45, 37, 29, 21, 13, 5, 28, 20, 12, 4
];

const DES_PC2: number[] = [
  14, 17, 11, 24, 1, 5, 3, 28, 15, 6, 21, 10,
  23, 19, 12, 4, 26, 8, 16, 7, 27, 20, 13, 2,
  41, 52, 31, 37, 47, 55, 30, 40, 51, 45, 33, 48,
  44, 49, 39, 56, 34, 53, 46, 42, 50, 36, 29, 32
];

const DES_SHIFTS: number[] = [1, 1, 2, 2, 2, 2, 2, 2, 1, 2, 2, 2, 2, 2, 2, 1];

const DES_SBOX: number[] = [
  14, 4, 13, 1, 2, 15, 11, 8, 3, 10, 6, 12, 5, 9, 0, 7,
  0, 15, 7, 4, 14, 2, 13, 1, 10, 6, 12, 11, 9, 5, 3, 8,
  4, 1, 14, 8, 13, 6, 2, 11, 15, 12, 9, 7, 3, 10, 5, 0,
  15, 12, 8, 2, 4, 9, 1, 7, 5, 11, 3, 14, 10, 0, 6, 13,
  15, 1, 8, 14, 6, 11, 3, 4, 9, 7, 2, 13, 12, 0, 5, 10,
  3, 13, 4, 7, 15, 2, 8, 14, 12, 0, 1, 10, 6, 9, 11, 5,
  0, 14, 7, 11, 10, 4, 13, 1, 5, 8, 12, 6, 9, 3, 2, 15,
  13, 8, 10, 1, 3, 15, 4, 2, 11, 6, 7, 12, 0, 5, 14, 9,
  10, 0, 9, 14, 6, 3, 15, 5, 1, 13, 12, 7, 11, 4, 2, 8,
  13, 7, 0, 9, 3, 4, 6, 10, 2, 8, 5, 14, 12, 11, 15, 1,
  13, 6, 4, 9, 8, 15, 3, 0, 11, 1, 2, 12, 5, 10, 14, 7,
  1, 10, 13, 0, 6, 9, 8, 7, 4, 15, 14, 3, 11, 5, 2, 12,
  7, 13, 14, 3, 0, 6, 9, 10, 1, 2, 8, 5, 11, 12, 4, 15,
  13, 8, 11, 5, 6, 15, 0, 3, 4, 7, 2, 12, 1, 10, 14, 9,
  10, 6, 9, 0, 12, 11, 7, 13, 15, 1, 3, 14, 5, 2, 8, 4,
  3, 15, 0, 6, 10, 1, 13, 8, 9, 4, 5, 11, 12, 7, 2, 14,
  2, 12, 4, 1, 7, 10, 11, 6, 8, 5, 3, 15, 13, 0, 14, 9,
  14, 11, 2, 12, 4, 7, 13, 1, 5, 0, 15, 10, 3, 9, 8, 6,
  4, 2, 1, 11, 10, 13, 7, 8, 15, 9, 12, 5, 6, 3, 0, 14,
  11, 8, 12, 7, 1, 14, 2, 13, 6, 15, 0, 9, 10, 4, 5, 3,
  12, 1, 10, 15, 9, 2, 6, 8, 0, 13, 3, 4, 14, 7, 5, 11,
  10, 15, 4, 2, 7, 12, 9, 5, 6, 1, 13, 14, 0, 11, 3, 8,
  9, 14, 15, 5, 2, 8, 12, 3, 7, 0, 4, 10, 1, 13, 11, 6,
  4, 3, 2, 12, 9, 5, 15, 10, 11, 14, 1, 7, 6, 0, 8, 13,
  4, 11, 2, 14, 15, 0, 8, 13, 3, 12, 9, 7, 5, 10, 6, 1,
  13, 0, 11, 7, 4, 9, 1, 10, 14, 3, 5, 12, 2, 15, 8, 6,
  1, 4, 11, 13, 12, 3, 7, 14, 10, 15, 6, 8, 0, 5, 9, 2,
  6, 11, 13, 8, 1, 4, 10, 7, 9, 5, 0, 15, 14, 2, 3, 12,
  13, 2, 8, 4, 6, 15, 11, 1, 10, 9, 3, 14, 5, 0, 12, 7,
  1, 15, 13, 8, 10, 3, 7, 4, 12, 5, 6, 11, 0, 14, 9, 2,
  7, 11, 4, 1, 9, 12, 14, 2, 0, 6, 10, 13, 15, 3, 5, 8,
  2, 1, 14, 7, 4, 10, 8, 13, 15, 12, 9, 0, 3, 5, 6, 11
];

function desBit(bytes: Uint8Array, pos: number): number {
  // pos is 1..64, most significant bit first.
  const index = (pos - 1) >> 3;
  const shift = 7 - ((pos - 1) & 7);
  return (bytes[index] >> shift) & 1;
}

function desSetBit(bytes: Uint8Array, pos: number, value: number): void {
  const index = (pos - 1) >> 3;
  const shift = 7 - ((pos - 1) & 7);
  if (value !== 0) {
    bytes[index] |= 1 << shift;
  } else {
    bytes[index] &= ~(1 << shift);
  }
}

function desPermute(input: Uint8Array, table: number[]): Uint8Array {
  const out = new Uint8Array(table.length / 8);
  for (let i = 0; i < table.length; i++) {
    desSetBit(out, i + 1, desBit(input, table[i]));
  }
  return out;
}

function desRotateKeyHalf(half: Uint8Array, bits: number): Uint8Array {
  // 28 bits stored in 4 bytes (first 28 bits).
  const out = new Uint8Array(4);
  const total = 28;
  for (let i = 0; i < total; i++) {
    const src = (i + bits) % total + 1;
    desSetBit(out, i + 1, desBit(half, src));
  }
  return out;
}

function desSubkeys(key: Uint8Array): Uint8Array[] {
  const pc1 = desPermute(key, DES_PC1);
  let c = new Uint8Array(4);
  let d = new Uint8Array(4);
  for (let i = 0; i < 28; i++) {
    desSetBit(c, i + 1, desBit(pc1, i + 1));
    desSetBit(d, i + 1, desBit(pc1, i + 29));
  }
  const cd = new Uint8Array(7);
  const keys: Uint8Array[] = [];
  for (let round = 0; round < 16; round++) {
    c = desRotateKeyHalf(c, DES_SHIFTS[round]);
    d = desRotateKeyHalf(d, DES_SHIFTS[round]);
    for (let i = 0; i < 28; i++) {
      desSetBit(cd, i + 1, desBit(c, i + 1));
      desSetBit(cd, i + 29, desBit(d, i + 1));
    }
    keys.push(desPermute(cd, DES_PC2));
  }
  return keys;
}

function desFeistel(r: Uint8Array, subkey: Uint8Array): Uint8Array {
  // r: 4 bytes (32 bits), subkey: 6 bytes (48 bits).
  const expanded = desPermute(r, DES_E);
  const x = xorBytes(expanded, subkey);
  const sOut = new Uint8Array(4);
  for (let i = 0; i < 8; i++) {
    // 6 bits from x.
    const bitPos = i * 6 + 1;
    const b1 = desBit(x, bitPos);
    const b2 = desBit(x, bitPos + 1);
    const b3 = desBit(x, bitPos + 2);
    const b4 = desBit(x, bitPos + 3);
    const b5 = desBit(x, bitPos + 4);
    const b6 = desBit(x, bitPos + 5);
    const row = (b1 << 1) | b6;
    const col = (b2 << 3) | (b3 << 2) | (b4 << 1) | b5;
    const value = DES_SBOX[i * 64 + row * 16 + col];
    for (let k = 0; k < 4; k++) {
      desSetBit(sOut, i * 4 + k + 1, (value >> (3 - k)) & 1);
    }
  }
  return desPermute(sOut, DES_P);
}

function desCryptBlock(block: Uint8Array, subkeys: Uint8Array[]): Uint8Array {
  const ip = desPermute(block, DES_IP);
  let l = ip.slice(0, 4);
  let r = ip.slice(4, 8);
  for (let round = 0; round < 16; round++) {
    const f = desFeistel(r, subkeys[round]);
    const newR = xorBytes(l, f);
    l = r;
    r = newR;
  }
  const pre = new Uint8Array(8);
  pre.set(r, 0);
  pre.set(l, 4);
  return desPermute(pre, DES_FP);
}

export class DesCipher {
  private readonly subkeys: Uint8Array[];

  constructor(key: Uint8Array) {
    if (key.length !== 8) {
      throw new Error('DES key must be 8 bytes');
    }
    this.subkeys = desSubkeys(key);
  }

  encryptBlock(block: Uint8Array): Uint8Array {
    if (block.length !== 8) {
      throw new Error('DES block must be 8 bytes');
    }
    return desCryptBlock(block, this.subkeys);
  }

  decryptBlock(block: Uint8Array): Uint8Array {
    if (block.length !== 8) {
      throw new Error('DES block must be 8 bytes');
    }
    const reversed = this.subkeys.slice().reverse();
    return desCryptBlock(block, reversed);
  }
}

export class Des3Cipher {
  private readonly k1: DesCipher;
  private readonly k2: DesCipher;
  private readonly k3: DesCipher;

  constructor(key: Uint8Array) {
    if (key.length !== 16 && key.length !== 24) {
      throw new Error('3DES key must be 16 or 24 bytes');
    }
    this.k1 = new DesCipher(key.slice(0, 8));
    this.k2 = new DesCipher(key.slice(8, 16));
    this.k3 = new DesCipher(key.length === 24 ? key.slice(16, 24) : key.slice(0, 8));
  }

  encryptBlock(block: Uint8Array): Uint8Array {
    return this.k3.encryptBlock(this.k2.decryptBlock(this.k1.encryptBlock(block)));
  }

  decryptBlock(block: Uint8Array): Uint8Array {
    return this.k1.decryptBlock(this.k2.encryptBlock(this.k3.decryptBlock(block)));
  }
}

// --- AES ---

const AES_SBOX: number[] = [
  0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76,
  0xca, 0x82, 0xc9, 0x7d, 0xfa, 0x59, 0x47, 0xf0, 0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4, 0x72, 0xc0,
  0xb7, 0xfd, 0x93, 0x26, 0x36, 0x3f, 0xf7, 0xcc, 0x34, 0xa5, 0xe5, 0xf1, 0x71, 0xd8, 0x31, 0x15,
  0x04, 0xc7, 0x23, 0xc3, 0x18, 0x96, 0x05, 0x9a, 0x07, 0x12, 0x80, 0xe2, 0xeb, 0x27, 0xb2, 0x75,
  0x09, 0x83, 0x2c, 0x1a, 0x1b, 0x6e, 0x5a, 0xa0, 0x52, 0x3b, 0xd6, 0xb3, 0x29, 0xe3, 0x2f, 0x84,
  0x53, 0xd1, 0x00, 0xed, 0x20, 0xfc, 0xb1, 0x5b, 0x6a, 0xcb, 0xbe, 0x39, 0x4a, 0x4c, 0x58, 0xcf,
  0xd0, 0xef, 0xaa, 0xfb, 0x43, 0x4d, 0x33, 0x85, 0x45, 0xf9, 0x02, 0x7f, 0x50, 0x3c, 0x9f, 0xa8,
  0x51, 0xa3, 0x40, 0x8f, 0x92, 0x9d, 0x38, 0xf5, 0xbc, 0xb6, 0xda, 0x21, 0x10, 0xff, 0xf3, 0xd2,
  0xcd, 0x0c, 0x13, 0xec, 0x5f, 0x97, 0x44, 0x17, 0xc4, 0xa7, 0x7e, 0x3d, 0x64, 0x5d, 0x19, 0x73,
  0x60, 0x81, 0x4f, 0xdc, 0x22, 0x2a, 0x90, 0x88, 0x46, 0xee, 0xb8, 0x14, 0xde, 0x5e, 0x0b, 0xdb,
  0xe0, 0x32, 0x3a, 0x0a, 0x49, 0x06, 0x24, 0x5c, 0xc2, 0xd3, 0xac, 0x62, 0x91, 0x95, 0xe4, 0x79,
  0xe7, 0xc8, 0x37, 0x6d, 0x8d, 0xd5, 0x4e, 0xa9, 0x6c, 0x56, 0xf4, 0xea, 0x65, 0x7a, 0xae, 0x08,
  0xba, 0x78, 0x25, 0x2e, 0x1c, 0xa6, 0xb4, 0xc6, 0xe8, 0xdd, 0x74, 0x1f, 0x4b, 0xbd, 0x8b, 0x8a,
  0x70, 0x3e, 0xb5, 0x66, 0x48, 0x03, 0xf6, 0x0e, 0x61, 0x35, 0x57, 0xb9, 0x86, 0xc1, 0x1d, 0x9e,
  0xe1, 0xf8, 0x98, 0x11, 0x69, 0xd9, 0x8e, 0x94, 0x9b, 0x1e, 0x87, 0xe9, 0xce, 0x55, 0x28, 0xdf,
  0x8c, 0xa1, 0x89, 0x0d, 0xbf, 0xe6, 0x42, 0x68, 0x41, 0x99, 0x2d, 0x0f, 0xb0, 0x54, 0xbb, 0x16
];

const AES_INV_SBOX: number[] = [
  0x52, 0x09, 0x6a, 0xd5, 0x30, 0x36, 0xa5, 0x38, 0xbf, 0x40, 0xa3, 0x9e, 0x81, 0xf3, 0xd7, 0xfb,
  0x7c, 0xe3, 0x39, 0x82, 0x9b, 0x2f, 0xff, 0x87, 0x34, 0x8e, 0x43, 0x44, 0xc4, 0xde, 0xe9, 0xcb,
  0x54, 0x7b, 0x94, 0x32, 0xa6, 0xc2, 0x23, 0x3d, 0xee, 0x4c, 0x95, 0x0b, 0x42, 0xfa, 0xc3, 0x4e,
  0x08, 0x2e, 0xa1, 0x66, 0x28, 0xd9, 0x24, 0xb2, 0x76, 0x5b, 0xa2, 0x49, 0x6d, 0x8b, 0xd1, 0x25,
  0x72, 0xf8, 0xf6, 0x64, 0x86, 0x68, 0x98, 0x16, 0xd4, 0xa4, 0x5c, 0xcc, 0x5d, 0x65, 0xb6, 0x92,
  0x6c, 0x70, 0x48, 0x50, 0xfd, 0xed, 0xb9, 0xda, 0x5e, 0x15, 0x46, 0x57, 0xa7, 0x8d, 0x9d, 0x84,
  0x90, 0xd8, 0xab, 0x00, 0x8c, 0xbc, 0xd3, 0x0a, 0xf7, 0xe4, 0x58, 0x05, 0xb8, 0xb3, 0x45, 0x06,
  0xd0, 0x2c, 0x1e, 0x8f, 0xca, 0x3f, 0x0f, 0x02, 0xc1, 0xaf, 0xbd, 0x03, 0x01, 0x13, 0x8a, 0x6b,
  0x3a, 0x91, 0x11, 0x41, 0x4f, 0x67, 0xdc, 0xea, 0x97, 0xf2, 0xcf, 0xce, 0xf0, 0xb4, 0xe6, 0x73,
  0x96, 0xac, 0x74, 0x22, 0xe7, 0xad, 0x35, 0x85, 0xe2, 0xf9, 0x37, 0xe8, 0x1c, 0x75, 0xdf, 0x6e,
  0x47, 0xf1, 0x1a, 0x71, 0x1d, 0x29, 0xc5, 0x89, 0x6f, 0xb7, 0x62, 0x0e, 0xaa, 0x18, 0xbe, 0x1b,
  0xfc, 0x56, 0x3e, 0x4b, 0xc6, 0xd2, 0x79, 0x20, 0x9a, 0xdb, 0xc0, 0xfe, 0x78, 0xcd, 0x5a, 0xf4,
  0x1f, 0xdd, 0xa8, 0x33, 0x88, 0x07, 0xc7, 0x31, 0xb1, 0x12, 0x10, 0x59, 0x27, 0x80, 0xec, 0x5f,
  0x60, 0x51, 0x7f, 0xa9, 0x19, 0xb5, 0x4a, 0x0d, 0x2d, 0xe5, 0x7a, 0x9f, 0x93, 0xc9, 0x9c, 0xef,
  0xa0, 0xe0, 0x3b, 0x4d, 0xae, 0x2a, 0xf5, 0xb0, 0xc8, 0xeb, 0xbb, 0x3c, 0x83, 0x53, 0x99, 0x61,
  0x17, 0x2b, 0x04, 0x7e, 0xba, 0x77, 0xd6, 0x26, 0xe1, 0x69, 0x14, 0x63, 0x55, 0x21, 0x0c, 0x7d
];

const AES_RCON: number[] = [
  0x00, 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36, 0x6c, 0xd8, 0xab, 0x4d
];

function aesXt(a: number): number {
  const shifted = (a << 1) & 0xFF;
  return (a & 0x80) !== 0 ? (shifted ^ 0x1B) : shifted;
}

function aesMul(a: number, b: number): number {
  let result = 0;
  let x = a;
  let y = b;
  while (y > 0) {
    if ((y & 1) !== 0) {
      result ^= x;
    }
    x = aesXt(x);
    y >>= 1;
  }
  return result;
}

function aesExpandKey(key: Uint8Array): Uint8Array {
  const nk = key.length / 4;
  let nr = 10;
  if (nk === 6) {
    nr = 12;
  } else if (nk === 8) {
    nr = 14;
  }
  const totalWords = 4 * (nr + 1);
  const w = new Uint8Array(totalWords * 4);
  w.set(key, 0);
  for (let i = nk; i < totalWords; i++) {
    const temp = [w[(i - 1) * 4], w[(i - 1) * 4 + 1], w[(i - 1) * 4 + 2], w[(i - 1) * 4 + 3]];
    if (i % nk === 0) {
      const t = temp[0];
      temp[0] = AES_SBOX[temp[1]] ^ AES_RCON[i / nk];
      temp[1] = AES_SBOX[temp[2]];
      temp[2] = AES_SBOX[temp[3]];
      temp[3] = AES_SBOX[t];
    } else if (nk > 6 && i % nk === 4) {
      temp[0] = AES_SBOX[temp[0]];
      temp[1] = AES_SBOX[temp[1]];
      temp[2] = AES_SBOX[temp[2]];
      temp[3] = AES_SBOX[temp[3]];
    }
    for (let k = 0; k < 4; k++) {
      w[i * 4 + k] = w[(i - nk) * 4 + k] ^ temp[k];
    }
  }
  return w;
}

function aesAddRoundKey(state: Uint8Array, key: Uint8Array, round: number): void {
  for (let i = 0; i < 16; i++) {
    state[i] ^= key[round * 16 + i];
  }
}

function aesSubBytes(state: Uint8Array, inverse: boolean): void {
  const box = inverse ? AES_INV_SBOX : AES_SBOX;
  for (let i = 0; i < 16; i++) {
    state[i] = box[state[i]];
  }
}

function aesShiftRows(state: Uint8Array, inverse: boolean): void {
  const out = new Uint8Array(16);
  for (let r = 0; r < 4; r++) {
    for (let c = 0; c < 4; c++) {
      let src = inverse ? (c - r + 4) % 4 : (c + r) % 4;
      out[r + c * 4] = state[r + src * 4];
    }
  }
  state.set(out, 0);
}

function aesMixColumns(state: Uint8Array, inverse: boolean): void {
  for (let c = 0; c < 4; c++) {
    const i = c * 4;
    const a0 = state[i];
    const a1 = state[i + 1];
    const a2 = state[i + 2];
    const a3 = state[i + 3];
    if (!inverse) {
      state[i] = aesMul(a0, 2) ^ aesMul(a1, 3) ^ a2 ^ a3;
      state[i + 1] = a0 ^ aesMul(a1, 2) ^ aesMul(a2, 3) ^ a3;
      state[i + 2] = a0 ^ a1 ^ aesMul(a2, 2) ^ aesMul(a3, 3);
      state[i + 3] = aesMul(a0, 3) ^ a1 ^ a2 ^ aesMul(a3, 2);
    } else {
      state[i] = aesMul(a0, 14) ^ aesMul(a1, 11) ^ aesMul(a2, 13) ^ aesMul(a3, 9);
      state[i + 1] = aesMul(a0, 9) ^ aesMul(a1, 14) ^ aesMul(a2, 11) ^ aesMul(a3, 13);
      state[i + 2] = aesMul(a0, 13) ^ aesMul(a1, 9) ^ aesMul(a2, 14) ^ aesMul(a3, 11);
      state[i + 3] = aesMul(a0, 11) ^ aesMul(a1, 13) ^ aesMul(a2, 9) ^ aesMul(a3, 14);
    }
  }
}

export class AesCipher {
  private readonly roundKey: Uint8Array;
  private readonly rounds: number;

  constructor(key: Uint8Array) {
    if (key.length !== 16 && key.length !== 24 && key.length !== 32) {
      throw new Error('AES key must be 16, 24 or 32 bytes');
    }
    this.roundKey = aesExpandKey(key);
    this.rounds = key.length === 16 ? 10 : (key.length === 24 ? 12 : 14);
  }

  encryptBlock(block: Uint8Array): Uint8Array {
    if (block.length !== 16) {
      throw new Error('AES block must be 16 bytes');
    }
    const state = block.slice();
    aesAddRoundKey(state, this.roundKey, 0);
    for (let round = 1; round <= this.rounds; round++) {
      aesSubBytes(state, false);
      aesShiftRows(state, false);
      if (round !== this.rounds) {
        aesMixColumns(state, false);
      }
      aesAddRoundKey(state, this.roundKey, round);
    }
    return state;
  }

  decryptBlock(block: Uint8Array): Uint8Array {
    if (block.length !== 16) {
      throw new Error('AES block must be 16 bytes');
    }
    const state = block.slice();
    aesAddRoundKey(state, this.roundKey, this.rounds);
    for (let round = this.rounds - 1; round >= 0; round--) {
      aesShiftRows(state, true);
      aesSubBytes(state, true);
      aesAddRoundKey(state, this.roundKey, round);
      if (round !== 0) {
        aesMixColumns(state, true);
      }
    }
    return state;
  }
}

export function aesCmac(key: Uint8Array, data: Uint8Array): Uint8Array {
  const aes = new AesCipher(key);
  const zero = new Uint8Array(16);
  const l = aes.encryptBlock(zero);
  const k1 = cmacDouble(l);
  const k2 = cmacDouble(k1);
  const blocks = data.length === 0 ? 1 : Math.ceil(data.length / 16);
  const complete = data.length > 0 && data.length % 16 === 0;
  let state = new Uint8Array(16);
  for (let n = 0; n < blocks; n++) {
    const start = n * 16;
    const block = new Uint8Array(16);
    const take = Math.min(16, data.length - start);
    if (take > 0) {
      block.set(data.slice(start, start + take), 0);
    }
    if (n === blocks - 1) {
      if (!complete) {
        block[take] = 0x80;
      }
      const k = complete ? k1 : k2;
      for (let i = 0; i < 16; i++) {
        block[i] ^= k[i];
      }
    }
    const x = xorBytes(state, block);
    state = aes.encryptBlock(x);
  }
  return state;
}

function cmacDouble(block: Uint8Array): Uint8Array {
  const out = new Uint8Array(16);
  for (let i = 0; i < 16; i++) {
    out[i] = ((block[i] << 1) | (i < 15 ? (block[i + 1] >> 7) : 0)) & 0xFF;
  }
  if ((block[0] & 0x80) !== 0) {
    out[15] ^= 0x87;
  }
  return out;
}
