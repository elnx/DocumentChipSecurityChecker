// SHA-1, SHA-224, SHA-256, SHA-384 and SHA-512 in pure ArkTS.

import { bytesToInt } from './bytes';

export class HashAlgorithm {
  static readonly SHA1 = new HashAlgorithm('SHA-1', '1.3.14.3.2.26', 20);
  static readonly SHA224 = new HashAlgorithm('SHA-224', '2.16.840.1.101.3.4.2.4', 28);
  static readonly SHA256 = new HashAlgorithm('SHA-256', '2.16.840.1.101.3.4.2.1', 32);
  static readonly SHA384 = new HashAlgorithm('SHA-384', '2.16.840.1.101.3.4.2.2', 48);
  static readonly SHA512 = new HashAlgorithm('SHA-512', '2.16.840.1.101.3.4.2.3', 64);

  readonly label: string;
  readonly objectIdentifier: string;
  readonly length: number;

  private constructor(label: string, objectIdentifier: string, length: number) {
    this.label = label;
    this.objectIdentifier = objectIdentifier;
    this.length = length;
  }

  static fromObjectIdentifier(oid: string): HashAlgorithm | null {
    const all = HashAlgorithm.all();
    for (let i = 0; i < all.length; i++) {
      if (all[i].objectIdentifier === oid) {
        return all[i];
      }
    }
    return null;
  }

  static all(): HashAlgorithm[] {
    return [
      HashAlgorithm.SHA1,
      HashAlgorithm.SHA224,
      HashAlgorithm.SHA256,
      HashAlgorithm.SHA384,
      HashAlgorithm.SHA512
    ];
  }

  digest(data: Uint8Array): Uint8Array {
    if (this === HashAlgorithm.SHA1) {
      return sha1(data);
    }
    if (this === HashAlgorithm.SHA224) {
      return sha224(data);
    }
    if (this === HashAlgorithm.SHA256) {
      return sha256(data);
    }
    if (this === HashAlgorithm.SHA384) {
      return sha384(data);
    }
    return sha512(data);
  }
}

function rotr32(x: number, n: number): number {
  return (x >>> n) | (x << (32 - n));
}

function rotl32(x: number, n: number): number {
  return (x << n) | (x >>> (32 - n));
}

function padMessage(data: Uint8Array, blockSize: number, lengthBytes: number): Uint8Array {
  const bitLength = data.length * 8;
  const rem = (data.length + 1 + lengthBytes) % blockSize;
  const padLen = rem === 0 ? 0 : blockSize - rem;
  const out = new Uint8Array(data.length + 1 + padLen + lengthBytes);
  out.set(data, 0);
  out[data.length] = 0x80;
  // 64-bit big-endian bit length (lengthBytes is 8 or 16).
  const lenOffset = out.length - lengthBytes;
  const high = Math.floor(bitLength / 0x100000000);
  const low = bitLength >>> 0;
  if (lengthBytes === 8) {
    out[lenOffset] = (high >>> 24) & 0xFF;
    out[lenOffset + 1] = (high >>> 16) & 0xFF;
    out[lenOffset + 2] = (high >>> 8) & 0xFF;
    out[lenOffset + 3] = high & 0xFF;
    out[lenOffset + 4] = (low >>> 24) & 0xFF;
    out[lenOffset + 5] = (low >>> 16) & 0xFF;
    out[lenOffset + 6] = (low >>> 8) & 0xFF;
    out[lenOffset + 7] = low & 0xFF;
  } else {
    for (let i = 0; i < 8; i++) {
      out[lenOffset + i] = 0;
    }
    out[lenOffset + 8] = (high >>> 24) & 0xFF;
    out[lenOffset + 9] = (high >>> 16) & 0xFF;
    out[lenOffset + 10] = (high >>> 8) & 0xFF;
    out[lenOffset + 11] = high & 0xFF;
    out[lenOffset + 12] = (low >>> 24) & 0xFF;
    out[lenOffset + 13] = (low >>> 16) & 0xFF;
    out[lenOffset + 14] = (low >>> 8) & 0xFF;
    out[lenOffset + 15] = low & 0xFF;
  }
  return out;
}

function wordsToBytes(words: number[], count: number): Uint8Array {
  const out = new Uint8Array(count * 4);
  for (let i = 0; i < count; i++) {
    const w = words[i];
    out[i * 4] = (w >>> 24) & 0xFF;
    out[i * 4 + 1] = (w >>> 16) & 0xFF;
    out[i * 4 + 2] = (w >>> 8) & 0xFF;
    out[i * 4 + 3] = w & 0xFF;
  }
  return out;
}

export function sha1(data: Uint8Array): Uint8Array {
  const msg = padMessage(data, 64, 8);
  let h0 = 0x67452301;
  let h1 = 0xEFCDAB89;
  let h2 = 0x98BADCFE;
  let h3 = 0x10325476;
  let h4 = 0xC3D2E1F0;
  const w = new Int32Array(80);
  for (let offset = 0; offset < msg.length; offset += 64) {
    for (let i = 0; i < 16; i++) {
      w[i] = bytesToInt(msg, offset + i * 4, 4);
    }
    for (let i = 16; i < 80; i++) {
      w[i] = rotl32(w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16], 1);
    }
    let a = h0;
    let b = h1;
    let c = h2;
    let d = h3;
    let e = h4;
    for (let i = 0; i < 80; i++) {
      let f = 0;
      let k = 0;
      if (i < 20) {
        f = (b & c) | ((~b) & d);
        k = 0x5A827999;
      } else if (i < 40) {
        f = b ^ c ^ d;
        k = 0x6ED9EBA1;
      } else if (i < 60) {
        f = (b & c) | (b & d) | (c & d);
        k = 0x8F1BBCDC;
      } else {
        f = b ^ c ^ d;
        k = 0xCA62C1D6;
      }
      const temp = (rotl32(a, 5) + f + e + k + w[i]) | 0;
      e = d;
      d = c;
      c = rotl32(b, 30);
      b = a;
      a = temp;
    }
    h0 = (h0 + a) | 0;
    h1 = (h1 + b) | 0;
    h2 = (h2 + c) | 0;
    h3 = (h3 + d) | 0;
    h4 = (h4 + e) | 0;
  }
  return wordsToBytes([h0, h1, h2, h3, h4], 5);
}

const SHA256_K: number[] = [
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
  0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
  0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
  0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
  0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
  0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
];

function sha256Core(data: Uint8Array, iv: number[]): number[] {
  const msg = padMessage(data, 64, 8);
  const h = [iv[0], iv[1], iv[2], iv[3], iv[4], iv[5], iv[6], iv[7]];
  const w = new Int32Array(64);
  for (let offset = 0; offset < msg.length; offset += 64) {
    for (let i = 0; i < 16; i++) {
      w[i] = bytesToInt(msg, offset + i * 4, 4);
    }
    for (let i = 16; i < 64; i++) {
      const s0 = rotr32(w[i - 15], 7) ^ rotr32(w[i - 15], 18) ^ (w[i - 15] >>> 3);
      const s1 = rotr32(w[i - 2], 17) ^ rotr32(w[i - 2], 19) ^ (w[i - 2] >>> 10);
      w[i] = (w[i - 16] + s0 + w[i - 7] + s1) | 0;
    }
    let a = h[0];
    let b = h[1];
    let c = h[2];
    let d = h[3];
    let e = h[4];
    let f = h[5];
    let g = h[6];
    let hh = h[7];
    for (let i = 0; i < 64; i++) {
      const s1 = rotr32(e, 6) ^ rotr32(e, 11) ^ rotr32(e, 25);
      const ch = (e & f) ^ ((~e) & g);
      const temp1 = (hh + s1 + ch + SHA256_K[i] + w[i]) | 0;
      const s0 = rotr32(a, 2) ^ rotr32(a, 13) ^ rotr32(a, 22);
      const maj = (a & b) ^ (a & c) ^ (b & c);
      const temp2 = (s0 + maj) | 0;
      hh = g;
      g = f;
      f = e;
      e = (d + temp1) | 0;
      d = c;
      c = b;
      b = a;
      a = (temp1 + temp2) | 0;
    }
    h[0] = (h[0] + a) | 0;
    h[1] = (h[1] + b) | 0;
    h[2] = (h[2] + c) | 0;
    h[3] = (h[3] + d) | 0;
    h[4] = (h[4] + e) | 0;
    h[5] = (h[5] + f) | 0;
    h[6] = (h[6] + g) | 0;
    h[7] = (h[7] + hh) | 0;
  }
  return h;
}

export function sha256(data: Uint8Array): Uint8Array {
  const iv = [
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
    0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19
  ];
  return wordsToBytes(sha256Core(data, iv), 8);
}

export function sha224(data: Uint8Array): Uint8Array {
  const iv = [
    0xc1059ed8, 0x367cd507, 0x3070dd17, 0xf70e5939,
    0xffc00b31, 0x68581511, 0x64f98fa7, 0xbefa4fa4
  ];
  return wordsToBytes(sha256Core(data, iv), 7);
}

const MASK64: bigint = (BigInt(1) << BigInt(64)) - BigInt(1);

function rotr64(x: bigint, n: number): bigint {
  const bn = BigInt(n);
  return ((x >> bn) | (x << (BigInt(64) - bn))) & MASK64;
}

const SHA512_K: bigint[] = [
  BigInt('0x428a2f98d728ae22'), BigInt('0x7137449123ef65cd'), BigInt('0xb5c0fbcfec4d3b2f'),
  BigInt('0xe9b5dba58189dbbc'), BigInt('0x3956c25bf348b538'), BigInt('0x59f111f1b605d019'),
  BigInt('0x923f82a4af194f9b'), BigInt('0xab1c5ed5da6d8118'), BigInt('0xd807aa98a3030242'),
  BigInt('0x12835b0145706fbe'), BigInt('0x243185be4ee4b28c'), BigInt('0x550c7dc3d5ffb4e2'),
  BigInt('0x72be5d74f27b896f'), BigInt('0x80deb1fe3b1696b1'), BigInt('0x9bdc06a725c71235'),
  BigInt('0xc19bf174cf692694'), BigInt('0xe49b69c19ef14ad2'), BigInt('0xefbe4786384f25e3'),
  BigInt('0x0fc19dc68b8cd5b5'), BigInt('0x240ca1cc77ac9c65'), BigInt('0x2de92c6f592b0275'),
  BigInt('0x4a7484aa6ea6e483'), BigInt('0x5cb0a9dcbd41fbd4'), BigInt('0x76f988da831153b5'),
  BigInt('0x983e5152ee66dfab'), BigInt('0xa831c66d2db43210'), BigInt('0xb00327c898fb213f'),
  BigInt('0xbf597fc7beef0ee4'), BigInt('0xc6e00bf33da88fc2'), BigInt('0xd5a79147930aa725'),
  BigInt('0x06ca6351e003826f'), BigInt('0x142929670a0e6e70'), BigInt('0x27b70a8546d22ffc'),
  BigInt('0x2e1b21385c26c926'), BigInt('0x4d2c6dfc5ac42aed'), BigInt('0x53380d139d95b3df'),
  BigInt('0x650a73548baf63de'), BigInt('0x766a0abb3c77b2a8'), BigInt('0x81c2c92e47edaee6'),
  BigInt('0x92722c851482353b'), BigInt('0xa2bfe8a14cf10364'), BigInt('0xa81a664bbc423001'),
  BigInt('0xc24b8b70d0f89791'), BigInt('0xc76c51a30654be30'), BigInt('0xd192e819d6ef5218'),
  BigInt('0xd69906245565a910'), BigInt('0xf40e35855771202a'), BigInt('0x106aa07032bbd1b8'),
  BigInt('0x19a4c116b8d2d0c8'), BigInt('0x1e376c085141ab53'), BigInt('0x2748774cdf8eeb99'),
  BigInt('0x34b0bcb5e19b48a8'), BigInt('0x391c0cb3c5c95a63'), BigInt('0x4ed8aa4ae3418acb'),
  BigInt('0x5b9cca4f7763e373'), BigInt('0x682e6ff3d6b2b8a3'), BigInt('0x748f82ee5defb2fc'),
  BigInt('0x78a5636f43172f60'), BigInt('0x84c87814a1f0ab72'), BigInt('0x8cc702081a6439ec'),
  BigInt('0x90befffa23631e28'), BigInt('0xa4506cebde82bde9'), BigInt('0xbef9a3f7b2c67915'),
  BigInt('0xc67178f2e372532b'), BigInt('0xca273eceea26619c'), BigInt('0xd186b8c721c0c207'),
  BigInt('0xeada7dd6cde0eb1e'), BigInt('0xf57d4f7fee6ed178'), BigInt('0x06f067aa72176fba'),
  BigInt('0x0a637dc5a2c898a6'), BigInt('0x113f9804bef90dae'), BigInt('0x1b710b35131c471b'),
  BigInt('0x28db77f523047d84'), BigInt('0x32caab7b40c72493'), BigInt('0x3c9ebe0a15c9bebc'),
  BigInt('0x431d67c49c100d4c'), BigInt('0x4cc5d4becb3e42b6'), BigInt('0x597f299cfc657e2a'),
  BigInt('0x5fcb6fab3ad6faec'), BigInt('0x6c44198c4a475817')
];

function sha512Core(data: Uint8Array, iv: bigint[]): bigint[] {
  const msg = padMessage(data, 128, 16);
  const h = [iv[0], iv[1], iv[2], iv[3], iv[4], iv[5], iv[6], iv[7]];
  const w: bigint[] = new Array<bigint>(80);
  for (let offset = 0; offset < msg.length; offset += 128) {
    for (let i = 0; i < 16; i++) {
      let v = BigInt(0);
      for (let k = 0; k < 8; k++) {
        v = (v << BigInt(8)) | BigInt(msg[offset + i * 8 + k]);
      }
      w[i] = v;
    }
    for (let i = 16; i < 80; i++) {
      const s0 = rotr64(w[i - 15], 1) ^ rotr64(w[i - 15], 8) ^ (w[i - 15] >> BigInt(7));
      const s1 = rotr64(w[i - 2], 19) ^ rotr64(w[i - 2], 61) ^ (w[i - 2] >> BigInt(6));
      w[i] = (w[i - 16] + s0 + w[i - 7] + s1) & MASK64;
    }
    let a = h[0];
    let b = h[1];
    let c = h[2];
    let d = h[3];
    let e = h[4];
    let f = h[5];
    let g = h[6];
    let hh = h[7];
    for (let i = 0; i < 80; i++) {
      const s1 = rotr64(e, 14) ^ rotr64(e, 18) ^ rotr64(e, 41);
      const ch = (e & f) ^ ((~e & MASK64) & g);
      const temp1 = (hh + s1 + ch + SHA512_K[i] + w[i]) & MASK64;
      const s0 = rotr64(a, 28) ^ rotr64(a, 34) ^ rotr64(a, 39);
      const maj = (a & b) ^ (a & c) ^ (b & c);
      const temp2 = (s0 + maj) & MASK64;
      hh = g;
      g = f;
      f = e;
      e = (d + temp1) & MASK64;
      d = c;
      c = b;
      b = a;
      a = (temp1 + temp2) & MASK64;
    }
    h[0] = (h[0] + a) & MASK64;
    h[1] = (h[1] + b) & MASK64;
    h[2] = (h[2] + c) & MASK64;
    h[3] = (h[3] + d) & MASK64;
    h[4] = (h[4] + e) & MASK64;
    h[5] = (h[5] + f) & MASK64;
    h[6] = (h[6] + g) & MASK64;
    h[7] = (h[7] + hh) & MASK64;
  }
  return h;
}

function bigWordsToBytes(words: bigint[], count: number): Uint8Array {
  const out = new Uint8Array(count * 8);
  for (let i = 0; i < count; i++) {
    let v = words[i];
    for (let k = 7; k >= 0; k--) {
      out[i * 8 + k] = Number(v & BigInt(0xFF));
      v >>= BigInt(8);
    }
  }
  return out;
}

export function sha512(data: Uint8Array): Uint8Array {
  const iv = [
    BigInt('0x6a09e667f3bcc908'), BigInt('0xbb67ae8584caa73b'), BigInt('0x3c6ef372fe94f82b'),
    BigInt('0xa54ff53a5f1d36f1'), BigInt('0x510e527fade682d1'), BigInt('0x9b05688c2b3e6c1f'),
    BigInt('0x1f83d9abfb41bd6b'), BigInt('0x5be0cd19137e2179')
  ];
  return bigWordsToBytes(sha512Core(data, iv), 8);
}

export function sha384(data: Uint8Array): Uint8Array {
  const iv = [
    BigInt('0xcbbb9d5dc1059ed8'), BigInt('0x629a292a367cd507'), BigInt('0x9159015a3070dd17'),
    BigInt('0x152fecd8f70e5939'), BigInt('0x67332667ffc00b31'), BigInt('0x8eb44a8768581511'),
    BigInt('0xdb0c2e0d64f98fa7'), BigInt('0x47b5481dbefa4fa4')
  ];
  return bigWordsToBytes(sha512Core(data, iv), 6);
}
