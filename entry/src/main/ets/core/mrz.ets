// ICAO 9303 MRZ parsing, check digits and access keys.

import { asciiEncode } from './bytes';
import { sha256, HashAlgorithm } from './hash';
import { FormatException } from './asn1';

export enum MrzFormat {
  TD1,
  TD2,
  TD3
}

export function formatLines(format: MrzFormat): number {
  return format === MrzFormat.TD1 ? 3 : 2;
}

export function formatLineLength(format: MrzFormat): number {
  if (format === MrzFormat.TD1) {
    return 30;
  }
  return format === MrzFormat.TD2 ? 36 : 44;
}

export enum MrzField {
  DOCUMENT_NUMBER,
  BIRTH_DATE,
  EXPIRY_DATE,
  PERSONAL_NUMBER,
  COMPOSITE
}

export class PartialDate {
  readonly year: number;
  readonly month: number | null;
  readonly day: number | null;

  constructor(year: number, month: number | null = null, day: number | null = null) {
    this.year = year;
    this.month = month;
    this.day = day;
  }

  get isComplete(): boolean {
    return this.day !== null;
  }

  toDateTime(): Date | null {
    if (this.month === null || this.day === null) {
      return null;
    }
    return new Date(Date.UTC(this.year, this.month - 1, this.day));
  }

  toString(): string {
    let out = this.year.toString();
    while (out.length < 4) {
      out = '0' + out;
    }
    if (this.month !== null) {
      out += '-' + (this.month < 10 ? '0' + this.month : this.month.toString());
    }
    if (this.day !== null) {
      out += '-' + (this.day < 10 ? '0' + this.day : this.day.toString());
    }
    return out;
  }
}

export enum Sex {
  MALE,
  FEMALE,
  UNSPECIFIED
}

export class IcaoMrz {
  readonly text: string;
  readonly format: MrzFormat;
  readonly documentCode: string;
  readonly issuingState: string;
  readonly documentNumber: string;
  readonly lastName: string;
  readonly firstNames: string;
  readonly nationality: string;
  readonly birthDate: PartialDate | null;
  readonly sex: Sex;
  readonly expiryDate: Date | null;
  readonly optionalData: string;
  readonly optionalData2: string;
  readonly invalidFields: Set<MrzField>;

  constructor(
    text: string,
    format: MrzFormat,
    documentCode: string,
    issuingState: string,
    documentNumber: string,
    lastName: string,
    firstNames: string,
    nationality: string,
    birthDate: PartialDate | null,
    sex: Sex,
    expiryDate: Date | null,
    optionalData: string,
    optionalData2: string,
    invalidFields: Set<MrzField>
  ) {
    this.text = text;
    this.format = format;
    this.documentCode = documentCode;
    this.issuingState = issuingState;
    this.documentNumber = documentNumber;
    this.lastName = lastName;
    this.firstNames = firstNames;
    this.nationality = nationality;
    this.birthDate = birthDate;
    this.sex = sex;
    this.expiryDate = expiryDate;
    this.optionalData = optionalData;
    this.optionalData2 = optionalData2;
    this.invalidFields = invalidFields;
  }

  get isValid(): boolean {
    return this.invalidFields.size === 0;
  }

  static parse(text: string): IcaoMrz {
    const upper = text.toUpperCase().trim();
    const rows: string[] = [];
    let current = '';
    for (let i = 0; i < upper.length; i++) {
      const c = upper.charAt(i);
      if (c === ' ' || c === '\n' || c === '\r' || c === '\t') {
        if (current.length > 0) {
          rows.push(current);
          current = '';
        }
      } else {
        current += c;
      }
    }
    if (current.length > 0) {
      rows.push(current);
    }
    let clean = '';
    if (rows.length === 2 || rows.length === 3) {
      let width = MrzFormat.TD1;
      if (rows.length === 3) {
        width = 30;
      } else {
        let anyLong = false;
        for (let i = 0; i < rows.length; i++) {
          if (rows[i].length > 40) {
            anyLong = true;
          }
        }
        width = anyLong ? 44 : 36;
      }
      for (let i = 0; i < rows.length; i++) {
        clean += fitFillers(rows[i], width);
      }
    } else {
      for (let i = 0; i < rows.length; i++) {
        clean += rows[i];
      }
    }
    let format: MrzFormat;
    if (clean.length === 90) {
      format = MrzFormat.TD1;
    } else if (clean.length === 72) {
      format = MrzFormat.TD2;
    } else if (clean.length === 88) {
      format = MrzFormat.TD3;
    } else {
      throw new FormatException('No MRZ has ' + clean.length + ' characters');
    }
    for (let i = 0; i < clean.length; i++) {
      const c = clean.charAt(i);
      if (!((c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c === '<')) {
        throw new FormatException('An MRZ holds only A-Z, 0-9 and <');
      }
    }
    const width = formatLineLength(format);
    const lines: string[] = [];
    const count = formatLines(format);
    for (let i = 0; i < count; i++) {
      lines.push(clean.substring(i * width, (i + 1) * width));
    }
    if (format === MrzFormat.TD1) {
      return parseTd1(lines);
    }
    if (format === MrzFormat.TD2) {
      return parseTd2(lines);
    }
    return parseTd3(lines);
  }
}

function fitFillers(row: string, width: number): string {
  if (row.length < width) {
    let out = row;
    while (out.length < width) {
      out += '<';
    }
    return out;
  }
  if (row.length > width) {
    let onlyFillers = true;
    for (let i = width; i < row.length; i++) {
      if (row.charAt(i) !== '<') {
        onlyFillers = false;
        break;
      }
    }
    if (onlyFillers) {
      return row.substring(0, width);
    }
  }
  return row;
}

export function mrzCheckDigit(field: string): number {
  const weights: number[] = [7, 3, 1];
  let sum = 0;
  for (let i = 0; i < field.length; i++) {
    const unit = field.charCodeAt(i);
    let value = 0;
    if (unit >= 0x30 && unit <= 0x39) {
      value = unit - 0x30;
    } else if (unit >= 0x41 && unit <= 0x5A) {
      value = unit - 0x41 + 10;
    }
    sum += value * weights[i % 3];
  }
  return sum % 10;
}

function checkField(field: string, check: string, name: MrzField, invalid: Set<MrzField>): void {
  let digit = 0;
  if (check !== '<') {
    const parsed = parseInt(check, 10);
    if (isNaN(parsed)) {
      digit = -1;
    } else {
      digit = parsed;
    }
  }
  if (digit !== mrzCheckDigit(field)) {
    invalid.add(name);
  }
}

class DocumentNumberResult {
  readonly number: string;
  readonly optional: string;

  constructor(number: string, optional: string) {
    this.number = number;
    this.optional = optional;
  }
}

function documentNumber(
  first: string,
  check: string,
  optional: string,
  invalid: Set<MrzField>
): DocumentNumberResult {
  if (check === '<' && optional.charAt(0) !== '<') {
    const end = optional.indexOf('<');
    const overflow = end < 0 ? optional : optional.substring(0, end);
    const number = first + overflow.substring(0, overflow.length - 1);
    checkField(number, overflow.charAt(overflow.length - 1), MrzField.DOCUMENT_NUMBER, invalid);
    return new DocumentNumberResult(number, end < 0 ? '' : filler(optional.substring(end)));
  }
  checkField(first, check, MrzField.DOCUMENT_NUMBER, invalid);
  return new DocumentNumberResult(filler(first), filler(optional));
}

class NamesResult {
  readonly last: string;
  readonly first: string;

  constructor(last: string, first: string) {
    this.last = last;
    this.first = first;
  }
}

function names(field: string): NamesResult {
  let end = field.length;
  while (end > 0 && field.charAt(end - 1) === '<') {
    end--;
  }
  const trimmed = field.substring(0, end);
  const split = trimmed.indexOf('<<');
  const last = split < 0 ? trimmed : trimmed.substring(0, split);
  const first = split < 0 ? '' : trimmed.substring(split + 2);
  const spaced = (part: string): string => {
    const words: string[] = [];
    let word = '';
    for (let i = 0; i < part.length; i++) {
      const c = part.charAt(i);
      if (c === '<') {
        if (word.length > 0) {
          words.push(word);
          word = '';
        }
      } else {
        word += c;
      }
    }
    if (word.length > 0) {
      words.push(word);
    }
    return words.join(' ');
  };
  return new NamesResult(spaced(last), spaced(first));
}

function code(field: string): string {
  return field.replace(/</g, '');
}

function filler(field: string): string {
  let start = 0;
  let end = field.length;
  while (start < end && field.charAt(start) === '<') {
    start++;
  }
  while (end > start && field.charAt(end - 1) === '<') {
    end--;
  }
  return field.substring(start, end).replace(/</g, ' ');
}

function sexOf(char: string): Sex {
  if (char === 'M') {
    return Sex.MALE;
  }
  if (char === 'F') {
    return Sex.FEMALE;
  }
  return Sex.UNSPECIFIED;
}

function twoDigits(text: string): number | null {
  if (text.length !== 2) {
    return null;
  }
  const a = text.charCodeAt(0);
  const b = text.charCodeAt(1);
  if (a < 0x30 || a > 0x39 || b < 0x30 || b > 0x39) {
    return null;
  }
  return (a - 0x30) * 10 + (b - 0x30);
}

function birthDate(field: string): PartialDate | null {
  const yy = twoDigits(field.substring(0, 2));
  if (yy === null) {
    return null;
  }
  const now = new Date().getUTCFullYear();
  const year = 2000 + yy > now ? 1900 + yy : 2000 + yy;
  const month = twoDigits(field.substring(2, 4));
  const day = twoDigits(field.substring(4, 6));
  if (month === null || month < 1 || month > 12) {
    return new PartialDate(year);
  }
  const days = new Date(Date.UTC(year, month, 0)).getUTCDate();
  if (day === null || day < 1 || day > days) {
    return new PartialDate(year, month);
  }
  return new PartialDate(year, month, day);
}

function expiryDate(field: string): Date | null {
  const yy = twoDigits(field.substring(0, 2));
  const month = twoDigits(field.substring(2, 4));
  const day = twoDigits(field.substring(4, 6));
  if (yy === null || month === null || day === null) {
    return null;
  }
  if (month < 1 || month > 12 || day < 1 || day > 31) {
    return null;
  }
  const now = new Date().getUTCFullYear();
  const year = 2000 + yy > now + 50 ? 1900 + yy : 2000 + yy;
  const date = new Date(Date.UTC(year, month - 1, day));
  if (date.getUTCMonth() !== month - 1) {
    return null;
  }
  return date;
}

export function mrzDate(date: PartialDate): string {
  let out = (date.year % 100).toString();
  if (out.length < 2) {
    out = '0' + out;
  }
  if (date.month === null) {
    out += '<<';
  } else {
    out += date.month < 10 ? '0' + date.month : date.month.toString();
  }
  if (date.day === null) {
    out += '<<';
  } else {
    out += date.day < 10 ? '0' + date.day : date.day.toString();
  }
  return out;
}

function parseTd1(lines: string[]): IcaoMrz {
  const line1 = lines[0];
  const line2 = lines[1];
  const line3 = lines[2];
  const invalid = new Set<MrzField>();
  const number = documentNumber(
    line1.substring(5, 14), line1.charAt(14), line1.substring(15, 30), invalid
  );
  checkField(line2.substring(0, 6), line2.charAt(6), MrzField.BIRTH_DATE, invalid);
  checkField(line2.substring(8, 14), line2.charAt(14), MrzField.EXPIRY_DATE, invalid);
  checkField(
    line1.substring(5, 30) + line2.substring(0, 7) + line2.substring(8, 15) +
      line2.substring(18, 29),
    line2.charAt(29),
    MrzField.COMPOSITE,
    invalid
  );
  const n = names(line3);
  return new IcaoMrz(
    lines.join('\n'),
    MrzFormat.TD1,
    code(line1.substring(0, 2)),
    code(line1.substring(2, 5)),
    number.number,
    n.last,
    n.first,
    code(line2.substring(15, 18)),
    birthDate(line2.substring(0, 6)),
    sexOf(line2.charAt(7)),
    expiryDate(line2.substring(8, 14)),
    number.optional,
    filler(line2.substring(18, 29)),
    invalid
  );
}

function parseTd2(lines: string[]): IcaoMrz {
  const line1 = lines[0];
  const line2 = lines[1];
  const invalid = new Set<MrzField>();
  const number = documentNumber(
    line2.substring(0, 9), line2.charAt(9), line2.substring(28, 35), invalid
  );
  checkField(line2.substring(13, 19), line2.charAt(19), MrzField.BIRTH_DATE, invalid);
  checkField(line2.substring(21, 27), line2.charAt(27), MrzField.EXPIRY_DATE, invalid);
  checkField(
    line2.substring(0, 10) + line2.substring(13, 20) + line2.substring(21, 35),
    line2.charAt(35),
    MrzField.COMPOSITE,
    invalid
  );
  const n = names(line1.substring(5));
  return new IcaoMrz(
    lines.join('\n'),
    MrzFormat.TD2,
    code(line1.substring(0, 2)),
    code(line1.substring(2, 5)),
    number.number,
    n.last,
    n.first,
    code(line2.substring(10, 13)),
    birthDate(line2.substring(13, 19)),
    sexOf(line2.charAt(20)),
    expiryDate(line2.substring(21, 27)),
    number.optional,
    '',
    invalid
  );
}

function parseTd3(lines: string[]): IcaoMrz {
  const line1 = lines[0];
  const line2 = lines[1];
  const invalid = new Set<MrzField>();
  checkField(line2.substring(0, 9), line2.charAt(9), MrzField.DOCUMENT_NUMBER, invalid);
  checkField(line2.substring(13, 19), line2.charAt(19), MrzField.BIRTH_DATE, invalid);
  checkField(line2.substring(21, 27), line2.charAt(27), MrzField.EXPIRY_DATE, invalid);
  const personal = line2.substring(28, 42);
  if (!(personal === '<<<<<<<<<<<<<<' && line2.charAt(42) === '<')) {
    checkField(personal, line2.charAt(42), MrzField.PERSONAL_NUMBER, invalid);
  }
  checkField(
    line2.substring(0, 10) + line2.substring(13, 20) + line2.substring(21, 43),
    line2.charAt(43),
    MrzField.COMPOSITE,
    invalid
  );
  const n = names(line1.substring(5));
  return new IcaoMrz(
    lines.join('\n'),
    MrzFormat.TD3,
    code(line1.substring(0, 2)),
    code(line1.substring(2, 5)),
    filler(line2.substring(0, 9)),
    n.last,
    n.first,
    code(line2.substring(10, 13)),
    birthDate(line2.substring(13, 19)),
    sexOf(line2.charAt(20)),
    expiryDate(line2.substring(21, 27)),
    filler(personal),
    '',
    invalid
  );
}

export class IcaoAccessKey {
  readonly paceSecret: Uint8Array;
  readonly paceReference: number;
  readonly information: string;

  constructor(paceSecret: Uint8Array, paceReference: number, information: string) {
    this.paceSecret = paceSecret;
    this.paceReference = paceReference;
    this.information = information;
  }

  static mrz(documentNumber: string, birthDate: PartialDate, expiryDate: Date): IcaoAccessKey {
    let number = documentNumber.toUpperCase().replace(/\s/g, '');
    if (number.length < 9) {
      while (number.length < 9) {
        number += '<';
      }
    }
    const birth = mrzDate(birthDate);
    const expiry = mrzDate(
      new PartialDate(expiryDate.getUTCFullYear(), expiryDate.getUTCMonth() + 1, expiryDate.getUTCDate())
    );
    const information = number + mrzCheckDigit(number).toString() +
      birth + mrzCheckDigit(birth).toString() +
      expiry + mrzCheckDigit(expiry).toString();
    const secret = HashAlgorithm.SHA1.digest(asciiEncode(information));
    return new IcaoAccessKey(secret, 1, information);
  }

  static can(can: string): IcaoAccessKey {
    const clean = can.replace(/\s/g, '');
    for (let i = 0; i < clean.length; i++) {
      const c = clean.charCodeAt(i);
      if (c < 0x30 || c > 0x39) {
        throw new Error('CAN must be digits only');
      }
    }
    return new IcaoAccessKey(asciiEncode(clean), 2, '');
  }

  get bacSeed(): Uint8Array {
    return this.paceSecret.slice(0, 16);
  }
}
