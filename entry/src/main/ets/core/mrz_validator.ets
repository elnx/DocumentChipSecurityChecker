// ICAO 9303 MRZ field validation and check-digit calculation.

import { FormatException } from './asn1';
import { IcaoAccessKey, PartialDate } from './mrz';

const WEIGHTS: number[] = [7, 3, 1];

export class MrzValidator {
  static computeCheckDigit(input: string): number {
    const normalized = input.toUpperCase();
    let sum = 0;
    for (let i = 0; i < normalized.length; i++) {
      const code = normalized.charCodeAt(i);
      let value = 0;
      if (code >= 48 && code <= 57) {
        value = code - 48;
      } else if (code >= 65 && code <= 90) {
        value = code - 55;
      } else if (code === 60) {
        value = 0;
      } else {
        throw new FormatException('Invalid MRZ character: ' + normalized.charAt(i));
      }
      sum += value * WEIGHTS[i % 3];
    }
    return sum % 10;
  }

  static validatePassportNumber(value: string): string | null {
    const v = value.trim().toUpperCase();
    if (v.length === 0) {
      return 'Enter passport number';
    }
    if (!/^[A-Z0-9<]{1,9}$/.test(v)) {
      return 'Use up to 9 letters/digits (A-Z, 0-9)';
    }
    return null;
  }

  static validateMrzDate(
    value: string,
    label: string,
    isExpiry: boolean = false
  ): string | null {
    const v = value.trim();
    if (v.length === 0) {
      return 'Enter ' + label + ' (YYMMDD)';
    }
    if (!/^\d{6}$/.test(v)) {
      return label + ' must be 6 digits (YYMMDD)';
    }
    const month = parseInt(v.substring(2, 4), 10);
    const day = parseInt(v.substring(4, 6), 10);
    if (month < 1 || month > 12) {
      return 'Invalid month in ' + label + ' (01-12)';
    }
    if (day < 1 || day > 31) {
      return 'Invalid day in ' + label + ' (01-31)';
    }
    const dt = MrzValidator.parseMrzDate(v, isExpiry);
    if (dt.getUTCMonth() + 1 !== month || dt.getUTCDate() !== day) {
      return 'Invalid calendar date in ' + label;
    }
    return null;
  }

  static parseMrzDate(yymmdd: string, isExpiry: boolean): Date {
    const yy = parseInt(yymmdd.substring(0, 2), 10);
    const mm = parseInt(yymmdd.substring(2, 4), 10);
    const dd = parseInt(yymmdd.substring(4, 6), 10);
    const nowYear = new Date().getFullYear();
    const currentCentury = Math.floor(nowYear / 100) * 100;
    let year = currentCentury + yy;
    if (!isExpiry && year > nowYear) {
      year -= 100;
    } else if (isExpiry && year < nowYear - 20) {
      year += 100;
    }
    return new Date(Date.UTC(year, mm - 1, dd));
  }

  static buildAccessKey(
    passportNumber: string,
    dateOfBirth: string,
    dateOfExpiry: string
  ): IcaoAccessKey {
    const docNo = passportNumber.trim().toUpperCase();
    const dob = MrzValidator.parseMrzDate(dateOfBirth.trim(), false);
    const doe = MrzValidator.parseMrzDate(dateOfExpiry.trim(), true);
    return IcaoAccessKey.mrz(
      docNo,
      new PartialDate(dob.getUTCFullYear(), dob.getUTCMonth() + 1, dob.getUTCDate()),
      doe
    );
  }
}
