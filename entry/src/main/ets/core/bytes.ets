// Byte, string and bigint helpers shared by the core modules.

const HEX_DIGITS = '0123456789ABCDEF';

export function sameBytes(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) {
    return false;
  }
  let difference = 0;
  for (let i = 0; i < a.length; i++) {
    difference |= a[i] ^ b[i];
  }
  return difference === 0;
}

export function concatBytes(parts: Uint8Array[]): Uint8Array {
  let length = 0;
  for (let i = 0; i < parts.length; i++) {
    length += parts[i].length;
  }
  const out = new Uint8Array(length);
  let offset = 0;
  for (let i = 0; i < parts.length; i++) {
    out.set(parts[i], offset);
    offset += parts[i].length;
  }
  return out;
}

export function xorBytes(a: Uint8Array, b: Uint8Array): Uint8Array {
  const out = new Uint8Array(a.length);
  for (let i = 0; i < a.length; i++) {
    out[i] = a[i] ^ b[i];
  }
  return out;
}

export function hexString(bytes: Uint8Array): string {
  let out = '';
  for (let i = 0; i < bytes.length; i++) {
    const b = bytes[i];
    out += HEX_DIGITS.charAt((b >> 4) & 0x0F);
    out += HEX_DIGITS.charAt(b & 0x0F);
  }
  return out;
}

export function hexBytes(hex: string): Uint8Array {
  let clean = '';
  for (let i = 0; i < hex.length; i++) {
    const c = hex.charCodeAt(i);
    if (c === 0x20 || c === 0x09 || c === 0x0A || c === 0x0D) {
      continue;
    }
    clean += hex.charAt(i);
  }
  if (clean.length % 2 !== 0) {
    throw new Error('Odd hex length');
  }
  const out = new Uint8Array(clean.length / 2);
  for (let i = 0; i < out.length; i++) {
    const value = parseInt(clean.substring(i * 2, i * 2 + 2), 16);
    if (isNaN(value)) {
      throw new Error('Invalid hex character');
    }
    out[i] = value;
  }
  return out;
}

export function unsignedBigInt(bytes: Uint8Array): bigint {
  if (bytes.length === 0) {
    return BigInt(0);
  }
  let hex = '';
  for (let i = 0; i < bytes.length; i++) {
    const b = bytes[i];
    hex += HEX_DIGITS.charAt((b >> 4) & 0x0F);
    hex += HEX_DIGITS.charAt(b & 0x0F);
  }
  return BigInt('0x' + hex);
}

export function bigIntBytes(value: bigint, length: number): Uint8Array {
  if (value < BigInt(0)) {
    throw new Error('Negative bigint cannot be encoded as unsigned bytes');
  }
  let hex = value.toString(16);
  if (hex.length > length * 2) {
    hex = hex.substring(hex.length - length * 2);
  }
  while (hex.length < length * 2) {
    hex = '0' + hex;
  }
  const out = new Uint8Array(length);
  for (let i = 0; i < length; i++) {
    out[i] = parseInt(hex.substring(i * 2, i * 2 + 2), 16);
  }
  return out;
}

export function bigIntByteLength(value: bigint): number {
  if (value < BigInt(0)) {
    throw new Error('Negative bigint has no unsigned byte length');
  }
  if (value === BigInt(0)) {
    return 0;
  }
  const hex = value.toString(16);
  return (hex.length + 1) >> 1;
}

export function bigIntBitLength(value: bigint): number {
  if (value < BigInt(0)) {
    throw new Error('Negative bigint has no bit length');
  }
  if (value === BigInt(0)) {
    return 0;
  }
  const hex = value.toString(16);
  let first = parseInt(hex.charAt(0), 16);
  let bits = (hex.length - 1) * 4;
  while (first > 0) {
    bits++;
    first >>= 1;
  }
  return bits;
}

export function modBig(a: bigint, m: bigint): bigint {
  let r = a % m;
  if (r < BigInt(0)) {
    r += m;
  }
  return r;
}

export function modPowBig(base: bigint, exponent: bigint, modulus: bigint): bigint {
  if (modulus <= BigInt(1)) {
    return BigInt(0);
  }
  if (exponent < BigInt(0)) {
    throw new Error('Negative exponent');
  }
  let result = BigInt(1) % modulus;
  let b = modBig(base, modulus);
  let e = exponent;
  while (e > BigInt(0)) {
    if ((e & BigInt(1)) === BigInt(1)) {
      result = (result * b) % modulus;
    }
    e >>= BigInt(1);
    if (e > BigInt(0)) {
      b = (b * b) % modulus;
    }
  }
  return result;
}

export function modInverseBig(a: bigint, m: bigint): bigint {
  if (m <= BigInt(1)) {
    throw new Error('Modulus must be > 1');
  }
  let oldR = modBig(a, m);
  let r = m;
  let oldS = BigInt(1);
  let s = BigInt(0);
  while (r !== BigInt(0)) {
    const q = oldR / r;
    const nextR = oldR - q * r;
    oldR = r;
    r = nextR;
    const nextS = oldS - q * s;
    oldS = s;
    s = nextS;
  }
  if (oldR !== BigInt(1)) {
    throw new Error('Modular inverse does not exist');
  }
  return modBig(oldS, m);
}

export function gcdBig(a: bigint, b: bigint): bigint {
  let x = a < BigInt(0) ? -a : a;
  let y = b < BigInt(0) ? -b : b;
  while (y !== BigInt(0)) {
    const t = x % y;
    x = y;
    y = t;
  }
  return x;
}

export function isEvenBig(a: bigint): boolean {
  return (a & BigInt(1)) === BigInt(0);
}

export function compareBytes(a: Uint8Array, b: Uint8Array): number {
  const n = a.length < b.length ? a.length : b.length;
  for (let i = 0; i < n; i++) {
    if (a[i] !== b[i]) {
      return a[i] - b[i];
    }
  }
  return a.length - b.length;
}

// --- Random provider (registered by the app with cryptoFramework) ---

export type RandomProvider = (length: number) => Uint8Array;

let randomProvider: RandomProvider | null = null;

export function setRandomProvider(provider: RandomProvider): void {
  randomProvider = provider;
}

export function randomBytes(length: number): Uint8Array {
  if (randomProvider === null) {
    throw new Error('Random provider is not configured');
  }
  return randomProvider(length);
}

export function randomBelow(limit: bigint): bigint {
  if (limit <= BigInt(1)) {
    throw new Error('Limit must be > 1');
  }
  const length = bigIntByteLength(limit) + 8;
  const value = unsignedBigInt(randomBytes(length));
  return value % (limit - BigInt(1)) + BigInt(1);
}

// --- ASCII / UTF-8 / Base64 ---

export function asciiDecode(bytes: Uint8Array, allowInvalid: boolean = true): string {
  let out = '';
  let chunk = '';
  for (let i = 0; i < bytes.length; i++) {
    const b = bytes[i];
    if (b > 0x7F) {
      if (!allowInvalid) {
        throw new Error('Invalid ASCII byte');
      }
      chunk += '\uFFFD';
    } else {
      chunk += String.fromCharCode(b);
    }
    if (chunk.length >= 4096) {
      out += chunk;
      chunk = '';
    }
  }
  return out + chunk;
}

export function asciiEncode(text: string): Uint8Array {
  const out = new Uint8Array(text.length);
  for (let i = 0; i < text.length; i++) {
    const c = text.charCodeAt(i);
    if (c > 0x7F) {
      throw new Error('Non-ASCII character');
    }
    out[i] = c;
  }
  return out;
}

export function latin1Decode(bytes: Uint8Array): string {
  let out = '';
  let chunk = '';
  for (let i = 0; i < bytes.length; i++) {
    chunk += String.fromCharCode(bytes[i]);
    if (chunk.length >= 4096) {
      out += chunk;
      chunk = '';
    }
  }
  return out + chunk;
}

export function utf8Decode(bytes: Uint8Array, allowMalformed: boolean = true): string {
  const codeUnits: number[] = [];
  let i = 0;
  while (i < bytes.length) {
    const b0 = bytes[i];
    if (b0 < 0x80) {
      codeUnits.push(b0);
      i++;
    } else if (b0 >= 0xC2 && b0 <= 0xDF) {
      if (i + 1 >= bytes.length || (bytes[i + 1] & 0xC0) !== 0x80) {
        if (!allowMalformed) {
          throw new Error('Malformed UTF-8');
        }
        codeUnits.push(0xFFFD);
        i++;
        continue;
      }
      codeUnits.push(((b0 & 0x1F) << 6) | (bytes[i + 1] & 0x3F));
      i += 2;
    } else if (b0 >= 0xE0 && b0 <= 0xEF) {
      if (i + 2 >= bytes.length || (bytes[i + 1] & 0xC0) !== 0x80 ||
        (bytes[i + 2] & 0xC0) !== 0x80) {
        if (!allowMalformed) {
          throw new Error('Malformed UTF-8');
        }
        codeUnits.push(0xFFFD);
        i++;
        continue;
      }
      const cp = ((b0 & 0x0F) << 12) | ((bytes[i + 1] & 0x3F) << 6) | (bytes[i + 2] & 0x3F);
      if (cp >= 0xD800 && cp <= 0xDFFF) {
        if (!allowMalformed) {
          throw new Error('Malformed UTF-8');
        }
        codeUnits.push(0xFFFD);
      } else {
        codeUnits.push(cp);
      }
      i += 3;
    } else if (b0 >= 0xF0 && b0 <= 0xF4) {
      if (i + 3 >= bytes.length || (bytes[i + 1] & 0xC0) !== 0x80 ||
        (bytes[i + 2] & 0xC0) !== 0x80 || (bytes[i + 3] & 0xC0) !== 0x80) {
        if (!allowMalformed) {
          throw new Error('Malformed UTF-8');
        }
        codeUnits.push(0xFFFD);
        i++;
        continue;
      }
      let cp = ((b0 & 0x07) << 18) | ((bytes[i + 1] & 0x3F) << 12) |
        ((bytes[i + 2] & 0x3F) << 6) | (bytes[i + 3] & 0x3F);
      if (cp < 0x10000 || cp > 0x10FFFF) {
        if (!allowMalformed) {
          throw new Error('Malformed UTF-8');
        }
        codeUnits.push(0xFFFD);
      } else {
        cp -= 0x10000;
        codeUnits.push(0xD800 + (cp >> 10));
        codeUnits.push(0xDC00 + (cp & 0x3FF));
      }
      i += 4;
    } else {
      if (!allowMalformed) {
        throw new Error('Malformed UTF-8');
      }
      codeUnits.push(0xFFFD);
      i++;
    }
  }
  let out = '';
  let chunk = '';
  for (let k = 0; k < codeUnits.length; k++) {
    chunk += String.fromCharCode(codeUnits[k]);
    if (chunk.length >= 4096) {
      out += chunk;
      chunk = '';
    }
  }
  return out + chunk;
}

export function utf8Encode(text: string): Uint8Array {
  const out: number[] = [];
  for (let i = 0; i < text.length; i++) {
    let cp = text.charCodeAt(i);
    if (cp >= 0xD800 && cp <= 0xDBFF && i + 1 < text.length) {
      const low = text.charCodeAt(i + 1);
      if (low >= 0xDC00 && low <= 0xDFFF) {
        cp = 0x10000 + ((cp - 0xD800) << 10) + (low - 0xDC00);
        i++;
      }
    }
    if (cp < 0x80) {
      out.push(cp);
    } else if (cp < 0x800) {
      out.push(0xC0 | (cp >> 6));
      out.push(0x80 | (cp & 0x3F));
    } else if (cp < 0x10000) {
      out.push(0xE0 | (cp >> 12));
      out.push(0x80 | ((cp >> 6) & 0x3F));
      out.push(0x80 | (cp & 0x3F));
    } else {
      out.push(0xF0 | (cp >> 18));
      out.push(0x80 | ((cp >> 12) & 0x3F));
      out.push(0x80 | ((cp >> 6) & 0x3F));
      out.push(0x80 | (cp & 0x3F));
    }
  }
  return new Uint8Array(out);
}

const B64_CHARS = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';

export function base64Encode(bytes: Uint8Array): string {
  let out = '';
  let i = 0;
  while (i + 2 < bytes.length) {
    const n = (bytes[i] << 16) | (bytes[i + 1] << 8) | bytes[i + 2];
    out += B64_CHARS.charAt((n >> 18) & 63);
    out += B64_CHARS.charAt((n >> 12) & 63);
    out += B64_CHARS.charAt((n >> 6) & 63);
    out += B64_CHARS.charAt(n & 63);
    i += 3;
  }
  const rest = bytes.length - i;
  if (rest === 1) {
    const n = bytes[i] << 16;
    out += B64_CHARS.charAt((n >> 18) & 63);
    out += B64_CHARS.charAt((n >> 12) & 63);
    out += '==';
  } else if (rest === 2) {
    const n = (bytes[i] << 16) | (bytes[i + 1] << 8);
    out += B64_CHARS.charAt((n >> 18) & 63);
    out += B64_CHARS.charAt((n >> 12) & 63);
    out += B64_CHARS.charAt((n >> 6) & 63);
    out += '=';
  }
  return out;
}

export function base64Decode(text: string): Uint8Array {
  const values: number[] = [];
  for (let i = 0; i < text.length; i++) {
    const c = text.charAt(i);
    if (c === '=') {
      values.push(0);
    } else {
      const idx = B64_CHARS.indexOf(c);
      if (idx < 0) {
        throw new Error('Invalid base64 character');
      }
      values.push(idx);
    }
  }
  if (values.length % 4 !== 0) {
    throw new Error('Invalid base64 length');
  }
  const out: number[] = [];
  for (let i = 0; i < values.length; i += 4) {
    const n = (values[i] << 18) | (values[i + 1] << 12) | (values[i + 2] << 6) | values[i + 3];
    out.push((n >> 16) & 0xFF);
    out.push((n >> 8) & 0xFF);
    out.push(n & 0xFF);
  }
  // Trim padding.
  let padding = 0;
  if (text.length >= 1 && text.charAt(text.length - 1) === '=') {
    padding++;
  }
  if (text.length >= 2 && text.charAt(text.length - 2) === '=') {
    padding++;
  }
  const result = new Uint8Array(out.length - padding);
  for (let i = 0; i < result.length; i++) {
    result[i] = out[i];
  }
  return result;
}

export function bytesToInt(bytes: Uint8Array, offset: number, length: number): number {
  let value = 0;
  for (let i = 0; i < length; i++) {
    value = (value << 8) | bytes[offset + i];
  }
  return value;
}

export function intToBytes(value: number, length: number): Uint8Array {
  const out = new Uint8Array(length);
  let v = value;
  for (let i = length - 1; i >= 0; i--) {
    out[i] = v & 0xFF;
    v = v >>> 8;
  }
  return out;
}

export function toHexUpperBig(value: bigint): string {
  return value.toString(16).toUpperCase();
}

export function padStart(text: string, length: number, pad: string): string {
  let out = text;
  while (out.length < length) {
    out = pad + out;
  }
  return out;
}
