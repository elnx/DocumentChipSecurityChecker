// BER-TLV parsing and DER encoding helpers, ported from eid_icao.

import {
  asciiDecode,
  asciiEncode,
  bigIntByteLength,
  bigIntBytes,
  compareBytes,
  concatBytes,
  latin1Decode,
  unsignedBigInt,
  utf8Decode,
  utf8Encode
} from './bytes';
import { FormatException } from './asn1';

export class Tlv {
  private readonly bytes: Uint8Array;
  private readonly start: number;
  private readonly valueStart: number;
  private readonly valueEnd: number;
  private readonly endPos: number;
  readonly tag: number;

  private constructor(
    bytes: Uint8Array,
    tag: number,
    start: number,
    valueStart: number,
    valueEnd: number,
    endPos: number
  ) {
    this.bytes = bytes;
    this.tag = tag;
    this.start = start;
    this.valueStart = valueStart;
    this.valueEnd = valueEnd;
    this.endPos = endPos;
  }

  static parse(bytes: Uint8Array, offset: number = 0): Tlv {
    let position = offset;
    const next = (): number => {
      if (position >= bytes.length) {
        throw new FormatException('Truncated TLV element');
      }
      return bytes[position++];
    };

    const first = next();
    let tag = first;
    if ((first & 0x1F) === 0x1F) {
      let byte = 0;
      let count = 0;
      do {
        byte = next();
        tag = (tag << 8) | byte;
        count++;
        if (count > 3) {
          throw new FormatException('Tag too long');
        }
      } while ((byte & 0x80) !== 0);
    }

    const lengthByte = next();
    if (lengthByte === 0x80) {
      if ((first & 0x20) === 0) {
        throw new FormatException('Indefinite primitive element');
      }
      const valueStart = position;
      while (true) {
        if (position + 2 > bytes.length) {
          throw new FormatException('Unterminated element');
        }
        if (bytes[position] === 0 && bytes[position + 1] === 0) {
          return new Tlv(bytes, tag, offset, valueStart, position, position + 2);
        }
        position = Tlv.parse(bytes, position).endPos;
      }
    }
    let length = lengthByte;
    if (lengthByte > 0x80) {
      const count = lengthByte & 0x7F;
      if (count > 3) {
        throw new FormatException('Length too long');
      }
      length = 0;
      for (let i = 0; i < count; i++) {
        length = (length << 8) | next();
      }
    }
    const end = position + length;
    if (end > bytes.length) {
      throw new FormatException('TLV element runs past the end');
    }
    return new Tlv(bytes, tag, offset, position, end, end);
  }

  static parseAll(bytes: Uint8Array): Tlv[] {
    const elements: Tlv[] = [];
    let offset = 0;
    while (offset < bytes.length) {
      const byte = bytes[offset];
      if (byte === 0x00 || byte === 0xFF) {
        offset++;
        continue;
      }
      const element = Tlv.parse(bytes, offset);
      elements.push(element);
      offset = element.endPos;
    }
    return elements;
  }

  static encodedSize(start: Uint8Array): number | null {
    let position = 0;
    if (start.length === 0) {
      return null;
    }
    if ((start[0] & 0x1F) === 0x1F) {
      do {
        position++;
        if (position >= start.length) {
          return null;
        }
      } while ((start[position] & 0x80) !== 0);
    }
    position++;
    if (position >= start.length) {
      return null;
    }
    const lengthByte = start[position++];
    if (lengthByte < 0x80) {
      return position + lengthByte;
    }
    const count = lengthByte & 0x7F;
    if (count === 0 || count > 3) {
      throw new FormatException('Unsupported length in a file header');
    }
    if (position + count > start.length) {
      return null;
    }
    let length = 0;
    for (let i = 0; i < count; i++) {
      length = (length << 8) | start[position + i];
    }
    return position + count + length;
  }

  get isConstructed(): boolean {
    let first = this.tag;
    while (first > 0xFF) {
      first >>= 8;
    }
    return (first & 0x20) !== 0;
  }

  get encoded(): Uint8Array {
    return this.bytes.subarray(this.start, this.endPos);
  }

  get value(): Uint8Array {
    return this.bytes.subarray(this.valueStart, this.valueEnd);
  }

  get children(): Tlv[] {
    const children: Tlv[] = [];
    const scope = this.bytes.subarray(0, this.valueEnd);
    let offset = this.valueStart;
    while (offset < this.valueEnd) {
      const child = Tlv.parse(scope, offset);
      children.push(child);
      offset = child.endPos;
    }
    return children;
  }

  child(tag: number): Tlv | null {
    const children = this.children;
    for (let i = 0; i < children.length; i++) {
      if (children[i].tag === tag) {
        return children[i];
      }
    }
    return null;
  }

  require(tag: number): Tlv {
    const found = this.child(tag);
    if (found === null) {
      throw new FormatException('Tag ' + tag.toString(16).toUpperCase() + ' missing');
    }
    return found;
  }

  get integer(): bigint {
    const bytes = this.value;
    if (bytes.length === 0) {
      throw new FormatException('Empty INTEGER');
    }
    const magnitude = unsignedBigInt(bytes);
    if ((bytes[0] & 0x80) === 0) {
      return magnitude;
    }
    return magnitude - (BigInt(1) << BigInt(8 * bytes.length));
  }

  get smallInteger(): number {
    const number = this.integer;
    if (number > BigInt(Number.MAX_SAFE_INTEGER) || number < BigInt(-Number.MAX_SAFE_INTEGER)) {
      throw new FormatException('INTEGER too large');
    }
    return Number(number);
  }

  get boolean(): boolean {
    return this.value.length > 0 && this.value[0] !== 0;
  }

  get objectIdentifier(): string {
    return decodeObjectIdentifier(this.value);
  }

  get bitString(): Uint8Array {
    const bytes = this.value;
    if (bytes.length === 0 || bytes[0] !== 0) {
      throw new FormatException('Unsupported BIT STRING');
    }
    return bytes.subarray(1);
  }

  get text(): string {
    if (this.tag === 0x1E) {
      let out = '';
      for (let i = 0; i + 1 < this.value.length; i += 2) {
        out += String.fromCharCode((this.value[i] << 8) | this.value[i + 1]);
      }
      return out;
    }
    if (this.tag === 0x14) {
      return latin1Decode(this.value);
    }
    return decodeText(this.value);
  }

  get time(): Date {
    const text = asciiDecode(this.value, false);
    const utc = this.tag === 0x17;
    let year = 0;
    let month = 0;
    let day = 0;
    let hour = 0;
    let minute = 0;
    let second = 0;
    let body = text;
    if (body.endsWith('Z')) {
      body = body.substring(0, body.length - 1);
    }
    if (utc) {
      if (body.length !== 10 && body.length !== 12) {
        throw new FormatException('Unsupported time');
      }
      year = parseInt(body.substring(0, 2), 10);
      year += year < 50 ? 2000 : 1900;
      month = parseInt(body.substring(2, 4), 10);
      day = parseInt(body.substring(4, 6), 10);
      hour = parseInt(body.substring(6, 8), 10);
      minute = parseInt(body.substring(8, 10), 10);
      second = body.length === 12 ? parseInt(body.substring(10, 12), 10) : 0;
    } else {
      const dot = body.indexOf('.');
      if (dot >= 0) {
        body = body.substring(0, dot);
      }
      if (body.length !== 12 && body.length !== 14) {
        throw new FormatException('Unsupported time');
      }
      year = parseInt(body.substring(0, 4), 10);
      month = parseInt(body.substring(4, 6), 10);
      day = parseInt(body.substring(6, 8), 10);
      hour = parseInt(body.substring(8, 10), 10);
      minute = parseInt(body.substring(10, 12), 10);
      second = body.length === 14 ? parseInt(body.substring(12, 14), 10) : 0;
    }
    return new Date(Date.UTC(year, month - 1, day, hour, minute, second));
  }
}

export function parseUntrusted<T>(parse: () => T): T {
  try {
    return parse();
  } catch (e) {
    if (e instanceof FormatException) {
      throw new FormatException(e.message);
    }
    if (e instanceof Error) {
      throw new FormatException('Malformed data (' + e.message + ')');
    }
    throw new FormatException('Malformed data');
  }
}

export function decodeText(bytes: Uint8Array): string {
  try {
    return utf8Decode(bytes, false);
  } catch (e) {
    return latin1Decode(bytes);
  }
}

export function decodeObjectIdentifier(bytes: Uint8Array): string {
  if (bytes.length === 0) {
    throw new FormatException('Empty OBJECT IDENTIFIER');
  }
  const parts: number[] = [];
  let value = 0;
  for (let i = 0; i < bytes.length; i++) {
    const byte = bytes[i];
    value = (value << 7) | (byte & 0x7F);
    if ((byte & 0x80) === 0) {
      if (parts.length === 0) {
        const first = value < 80 ? Math.floor(value / 40) : 2;
        parts.push(first);
        parts.push(value - 40 * first);
      } else {
        parts.push(value);
      }
      value = 0;
    }
  }
  if ((bytes[bytes.length - 1] & 0x80) !== 0) {
    throw new FormatException('Truncated OBJECT IDENTIFIER');
  }
  return parts.join('.');
}

export function encodeObjectIdentifier(dotted: string): Uint8Array {
  const pieces = dotted.split('.');
  const parts: number[] = [];
  for (let i = 0; i < pieces.length; i++) {
    parts.push(parseInt(pieces[i], 10));
  }
  const bytes: number[] = [];
  const add = (number: number): void => {
    const groups: number[] = [number & 0x7F];
    let rest = number >> 7;
    while (rest > 0) {
      groups.unshift((rest & 0x7F) | 0x80);
      rest >>= 7;
    }
    for (let i = 0; i < groups.length; i++) {
      bytes.push(groups[i]);
    }
  };
  add(parts[0] * 40 + parts[1]);
  for (let i = 2; i < parts.length; i++) {
    add(parts[i]);
  }
  return new Uint8Array(bytes);
}

export function tlv(tag: number, value: Uint8Array): Uint8Array {
  const tagBytes: number[] = [];
  let rest = tag;
  do {
    tagBytes.unshift(rest & 0xFF);
    rest >>= 8;
  } while (rest > 0);
  const length = value.length;
  const lengthBytes: number[] = [];
  if (length < 0x80) {
    lengthBytes.push(length);
  } else if (length < 0x100) {
    lengthBytes.push(0x81, length);
  } else if (length < 0x10000) {
    lengthBytes.push(0x82, (length >> 8) & 0xFF, length & 0xFF);
  } else {
    lengthBytes.push(0x83, (length >> 16) & 0xFF, (length >> 8) & 0xFF, length & 0xFF);
  }
  const header = new Uint8Array(tagBytes.length + lengthBytes.length);
  header.set(new Uint8Array(tagBytes), 0);
  header.set(new Uint8Array(lengthBytes), tagBytes.length);
  return concatBytes([header, value]);
}

export function derSequence(elements: Uint8Array[]): Uint8Array {
  return tlv(0x30, concatBytes(elements));
}

export function derSet(elements: Uint8Array[]): Uint8Array {
  const sorted = elements.slice();
  sorted.sort((a: Uint8Array, b: Uint8Array): number => compareBytes(a, b));
  return tlv(0x31, concatBytes(sorted));
}

export function derInteger(value: bigint): Uint8Array {
  if (value < BigInt(0)) {
    throw new Error('Negative INTEGER');
  }
  const bytes = value === BigInt(0)
    ? new Uint8Array(1)
    : bigIntBytes(value, bigIntByteLength(value));
  if ((bytes[0] & 0x80) !== 0) {
    const withZero = new Uint8Array(bytes.length + 1);
    withZero.set(bytes, 1);
    return tlv(0x02, withZero);
  }
  return tlv(0x02, bytes);
}

export function derObjectIdentifier(dotted: string): Uint8Array {
  return tlv(0x06, encodeObjectIdentifier(dotted));
}

export function derOctetString(bytes: Uint8Array): Uint8Array {
  return tlv(0x04, bytes);
}

export function derBitString(bits: Uint8Array): Uint8Array {
  const withZero = new Uint8Array(bits.length + 1);
  withZero[0] = 0;
  withZero.set(bits, 1);
  return tlv(0x03, withZero);
}

export function derUtf8String(text: string): Uint8Array {
  return tlv(0x0C, utf8Encode(text));
}

export function derPrintableString(text: string): Uint8Array {
  return tlv(0x13, asciiEncode(text));
}

export function derNull(): Uint8Array {
  return new Uint8Array([0x05, 0x00]);
}

export function derTime(time: Date): Uint8Array {
  const utc = new Date(time.getTime());
  const two = (v: number): string => {
    const s = v.toString();
    return s.length < 2 ? '0' + s : s;
  };
  const rest = two(utc.getUTCMonth() + 1) + two(utc.getUTCDate()) +
    two(utc.getUTCHours()) + two(utc.getUTCMinutes()) + two(utc.getUTCSeconds()) + 'Z';
  if (utc.getUTCFullYear() < 2050) {
    return tlv(0x17, asciiEncode(two(utc.getUTCFullYear() % 100) + rest));
  }
  return tlv(0x18, asciiEncode(utc.getUTCFullYear().toString() + rest));
}
