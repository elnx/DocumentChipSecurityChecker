// 1-line 30-character MRZ of Chinese card-format travel permits
// (往来港澳通行证 prefix CS/CR, 往来台湾通行证 prefix CD).

import { MrzValidator } from './mrz_validator';

export class ChineseCardMrzFields {
  readonly documentCode: string;
  readonly passportNumber: string;
  readonly dateOfBirth: string;
  readonly dateOfExpiry: string;
  readonly rawLine: string;

  constructor(
    documentCode: string,
    passportNumber: string,
    dateOfBirth: string,
    dateOfExpiry: string,
    rawLine: string
  ) {
    this.documentCode = documentCode;
    this.passportNumber = passportNumber;
    this.dateOfBirth = dateOfBirth;
    this.dateOfExpiry = dateOfExpiry;
    this.rawLine = rawLine;
  }

  get canonicalKey(): string {
    return this.passportNumber + '|' + this.dateOfBirth + '|' + this.dateOfExpiry;
  }
}

export class ChineseCardMrzParser {
  static parseLine(raw: string): ChineseCardMrzFields | null {
    const line = raw.trim().toUpperCase();
    if (line.length !== 30) {
      return null;
    }
    const docCode = line.substring(0, 2);
    if (!/^[A-Z][A-Z<]$/.test(docCode)) {
      return null;
    }
    if (line.charAt(12) !== '<' || line.charAt(20) !== '<' || line.charAt(28) !== '<') {
      return null;
    }
    if (!/^[0-9<]$/.test(line.charAt(29))) {
      return null;
    }
    const docNoRaw = line.substring(2, 11);
    const docNoCd = line.charAt(11);
    const doe = line.substring(13, 19);
    const doeCd = line.charAt(19);
    const dob = line.substring(21, 27);
    const dobCd = line.charAt(27);

    if (!/^[A-Z0-9<]{9}$/.test(docNoRaw) || !/^\d$/.test(docNoCd) ||
      !/^\d{6}$/.test(doe) || !/^\d$/.test(doeCd) ||
      !/^\d{6}$/.test(dob) || !/^\d$/.test(dobCd)) {
      return null;
    }
    if (MrzValidator.computeCheckDigit(docNoRaw) !== parseInt(docNoCd, 10)) {
      return null;
    }
    if (MrzValidator.computeCheckDigit(doe) !== parseInt(doeCd, 10)) {
      return null;
    }
    if (MrzValidator.computeCheckDigit(dob) !== parseInt(dobCd, 10)) {
      return null;
    }
    if (MrzValidator.validateMrzDate(doe, 'Expiry', true) !== null) {
      return null;
    }
    if (MrzValidator.validateMrzDate(dob, 'DOB', false) !== null) {
      return null;
    }
    const docNo = docNoRaw.replace(/</g, '');
    if (docNo.length === 0) {
      return null;
    }
    return new ChineseCardMrzFields(docCode, docNo, dob, doe, line);
  }
}
