// Minimal, strict ASN.1 DER/BER parser for X.509 certificates and CMS SignedData.

import {
  asciiDecode,
  latin1Decode,
  unsignedBigInt,
  utf8Decode
} from './bytes';

export class FormatException extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'FormatException';
  }
}

class ParseBudget {
  maxDepth: number;
  maxElements: number;
  elements: number = 0;

  constructor(maxDepth: number, maxElements: number) {
    this.maxDepth = maxDepth;
    this.maxElements = maxElements;
  }

  consume(depth: number): void {
    if (depth > this.maxDepth) {
      throw new FormatException('ASN.1 nesting depth exceeds limit (' + this.maxDepth + ')');
    }
    this.elements++;
    if (this.elements > this.maxElements) {
      throw new FormatException('ASN.1 element count exceeds limit (' + this.maxElements + ')');
    }
  }
}

export class Asn1ParseResult {
  element: Asn1Element;
  next: number;

  constructor(element: Asn1Element, next: number) {
    this.element = element;
    this.next = next;
  }
}

export class Asn1Element {
  readonly tag: number;
  readonly tagClass: number;
  readonly isConstructed: boolean;
  readonly tagNumber: number;
  readonly rawBytes: Uint8Array;
  readonly valueBytes: Uint8Array;
  readonly children: Asn1Element[];

  static readonly DEFAULT_MAX_DEPTH: number = 64;
  static readonly DEFAULT_MAX_ELEMENTS: number = 20000;

  constructor(
    tag: number,
    tagClass: number,
    isConstructed: boolean,
    tagNumber: number,
    rawBytes: Uint8Array,
    valueBytes: Uint8Array,
    children: Asn1Element[]
  ) {
    this.tag = tag;
    this.tagClass = tagClass;
    this.isConstructed = isConstructed;
    this.tagNumber = tagNumber;
    this.rawBytes = rawBytes;
    this.valueBytes = valueBytes;
    this.children = children;
  }

  get isUniversal(): boolean {
    return this.tagClass === 0;
  }

  get isContextSpecific(): boolean {
    return this.tagClass === 2;
  }

  static parse(
    data: Uint8Array,
    offset: number = 0,
    maxDepth: number = Asn1Element.DEFAULT_MAX_DEPTH,
    maxElements: number = Asn1Element.DEFAULT_MAX_ELEMENTS
  ): Asn1ParseResult {
    const budget = new ParseBudget(maxDepth, maxElements);
    return Asn1Element.parseInternal(data, offset, 0, budget);
  }

  private static parseInternal(
    data: Uint8Array,
    offset: number,
    depth: number,
    budget: ParseBudget
  ): Asn1ParseResult {
    budget.consume(depth);
    if (offset >= data.length) {
      throw new FormatException('Unexpected end of ASN.1 data');
    }
    const start = offset;
    let pos = offset;
    const firstByte = data[pos++];
    const tagClass = (firstByte >> 6) & 0x03;
    const isConstructed = (firstByte & 0x20) !== 0;
    let tagNumber = firstByte & 0x1F;

    if (tagNumber === 0x1F) {
      tagNumber = 0;
      let octets = 0;
      while (true) {
        if (pos >= data.length) {
          throw new FormatException('Truncated ASN.1 high tag number');
        }
        octets++;
        if (octets > 4) {
          throw new FormatException('ASN.1 high tag number too large');
        }
        const b = data[pos++];
        tagNumber = (tagNumber << 7) | (b & 0x7F);
        if ((b & 0x80) === 0) {
          break;
        }
      }
    }

    if (pos >= data.length) {
      throw new FormatException('Truncated ASN.1 length');
    }

    const lenByte = data[pos++];
    let length = 0;
    let isIndefinite = false;
    if (lenByte === 0x80) {
      if (!isConstructed) {
        throw new FormatException('Indefinite length is only valid for constructed ASN.1 elements');
      }
      isIndefinite = true;
      length = 0;
    } else if ((lenByte & 0x80) === 0) {
      length = lenByte;
    } else {
      const numOctets = lenByte & 0x7F;
      if (numOctets === 0 || numOctets > 4) {
        throw new FormatException('Unsupported ASN.1 length octets: ' + numOctets);
      }
      if (pos + numOctets > data.length) {
        throw new FormatException('Truncated ASN.1 multi-byte length');
      }
      length = 0;
      for (let i = 0; i < numOctets; i++) {
        length = (length << 8) | data[pos++];
      }
    }

    if (isIndefinite) {
      const children: Asn1Element[] = [];
      const valueStart = pos;
      while (true) {
        if (pos + 1 >= data.length) {
          throw new FormatException('Unterminated indefinite-length ASN.1');
        }
        if (data[pos] === 0x00 && data[pos + 1] === 0x00) {
          const valueEnd = pos;
          pos += 2;
          return new Asn1ParseResult(
            new Asn1Element(
              firstByte,
              tagClass,
              true,
              tagNumber,
              data.subarray(start, pos),
              data.subarray(valueStart, valueEnd),
              children
            ),
            pos
          );
        }
        const child = Asn1Element.parseInternal(data, pos, depth + 1, budget);
        children.push(child.element);
        pos = child.next;
      }
    }

    if (pos + length > data.length) {
      throw new FormatException(
        'ASN.1 element exceeds buffer (need ' + (pos + length) + ', have ' + data.length + ')'
      );
    }

    const valueBytes = data.subarray(pos, pos + length);
    const end = pos + length;
    const rawBytes = data.subarray(start, end);

    const children: Asn1Element[] = [];
    if (isConstructed) {
      let childOffset = 0;
      while (childOffset < valueBytes.length) {
        const child = Asn1Element.parseInternal(valueBytes, childOffset, depth + 1, budget);
        children.push(child.element);
        childOffset = child.next;
      }
    }

    return new Asn1ParseResult(
      new Asn1Element(
        firstByte,
        tagClass,
        isConstructed,
        tagNumber,
        rawBytes,
        valueBytes,
        children
      ),
      end
    );
  }

  decodeOid(): string {
    if (this.valueBytes.length === 0) {
      throw new FormatException('Empty OID');
    }
    const components: string[] = [];
    let value = 0;
    let isFirst = true;
    for (let i = 0; i < this.valueBytes.length; i++) {
      const b = this.valueBytes[i];
      value = (value << 7) | (b & 0x7F);
      if ((b & 0x80) === 0) {
        if (isFirst) {
          if (value < 40) {
            components.push('0');
            components.push(value.toString());
          } else if (value < 80) {
            components.push('1');
            components.push((value - 40).toString());
          } else {
            components.push('2');
            components.push((value - 80).toString());
          }
          isFirst = false;
        } else {
          components.push(value.toString());
        }
        value = 0;
      }
    }
    if (isFirst) {
      throw new FormatException('Truncated OID');
    }
    return components.join('.');
  }

  decodeUnsignedBigInt(): bigint {
    return unsignedBigInt(this.valueBytes);
  }

  decodeBitStringBytes(): Uint8Array {
    if (this.valueBytes.length === 0) {
      throw new FormatException('Empty BIT STRING');
    }
    return this.valueBytes.subarray(1);
  }

  decodeString(): string {
    if (this.isUniversal && this.tagNumber === 30) {
      let out = '';
      for (let i = 0; i + 1 < this.valueBytes.length; i += 2) {
        out += String.fromCharCode((this.valueBytes[i] << 8) | this.valueBytes[i + 1]);
      }
      return out;
    }
    if (this.isUniversal && this.tagNumber === 20) {
      return latin1Decode(this.valueBytes);
    }
    return utf8Decode(this.valueBytes, true);
  }

  decodeTime(): Date | null {
    const s = asciiDecode(this.valueBytes, true).trim();
    if (this.isUniversal && this.tagNumber === 23) {
      return parseUtcTime(s);
    }
    if (this.isUniversal && this.tagNumber === 24) {
      return parseGeneralizedTime(s);
    }
    return null;
  }
}

function allDigits(s: string): boolean {
  if (s.length === 0) {
    return false;
  }
  for (let i = 0; i < s.length; i++) {
    const c = s.charCodeAt(i);
    if (c < 0x30 || c > 0x39) {
      return false;
    }
  }
  return true;
}

export function parseUtcTime(s: string): Date | null {
  let body = s;
  if (body.endsWith('Z')) {
    body = body.substring(0, body.length - 1);
  }
  if ((body.length !== 10 && body.length !== 12) || !allDigits(body)) {
    return null;
  }
  const yy = parseInt(body.substring(0, 2), 10);
  const year = yy >= 50 ? 1900 + yy : 2000 + yy;
  const month = parseInt(body.substring(2, 4), 10);
  const day = parseInt(body.substring(4, 6), 10);
  const hour = parseInt(body.substring(6, 8), 10);
  const minute = parseInt(body.substring(8, 10), 10);
  const second = body.length === 12 ? parseInt(body.substring(10, 12), 10) : 0;
  return makeUtcDate(year, month, day, hour, minute, second);
}

export function parseGeneralizedTime(s: string): Date | null {
  let body = s;
  if (body.endsWith('Z')) {
    body = body.substring(0, body.length - 1);
  }
  const dot = body.indexOf('.');
  if (dot >= 0) {
    body = body.substring(0, dot);
  }
  if ((body.length !== 12 && body.length !== 14) || !allDigits(body)) {
    return null;
  }
  const year = parseInt(body.substring(0, 4), 10);
  const month = parseInt(body.substring(4, 6), 10);
  const day = parseInt(body.substring(6, 8), 10);
  const hour = parseInt(body.substring(8, 10), 10);
  const minute = parseInt(body.substring(10, 12), 10);
  const second = body.length === 14 ? parseInt(body.substring(12, 14), 10) : 0;
  return makeUtcDate(year, month, day, hour, minute, second);
}

function makeUtcDate(
  year: number,
  month: number,
  day: number,
  hour: number,
  minute: number,
  second: number
): Date | null {
  if (month < 1 || month > 12 || day < 1 || day > 31 ||
    hour > 23 || minute > 59 || second > 60) {
    return null;
  }
  const date = new Date(Date.UTC(year, month - 1, day, hour, minute, second));
  if (date.getUTCFullYear() !== year || date.getUTCMonth() !== month - 1 ||
    date.getUTCDate() !== day) {
    return null;
  }
  return date;
}
