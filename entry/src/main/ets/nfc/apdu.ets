// ISO 7816-4 command/response APDUs and card transport interfaces.

import { hexString } from '../core/bytes';
import { FormatException } from '../core/asn1';

export interface CardTransport {
  transmit(command: Uint8Array): Promise<Uint8Array>;
}

export class CardTransportException extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'CardTransportException';
  }
}

export class CardException extends Error {
  readonly command: string;
  readonly statusWord: number;

  constructor(command: string, statusWord: number) {
    super('CardException: ' + command + ' returned ' + statusWord.toString(16).toUpperCase());
    this.name = 'CardException';
    this.command = command;
    this.statusWord = statusWord;
  }

  get isNotFound(): boolean {
    return this.statusWord === 0x6A82;
  }

  get description(): string | null {
    switch (this.statusWord) {
      case 0x6281:
        return 'part of the returned data may be corrupted';
      case 0x6282:
        return 'end of file reached before reading the expected length';
      case 0x6700:
        return 'wrong length';
      case 0x6981:
        return 'command incompatible with the file structure';
      case 0x6982:
        return 'security status not satisfied';
      case 0x6983:
        return 'authentication method blocked';
      case 0x6985:
        return 'conditions of use not satisfied';
      case 0x6986:
        return 'command not allowed, no current file';
      case 0x6A80:
        return 'incorrect data';
      case 0x6A82:
        return 'file or application not found';
      case 0x6A86:
        return 'incorrect parameters P1-P2';
      case 0x6A87:
        return 'data length inconsistent with P1-P2';
      case 0x6B00:
        return 'offset outside the file';
      case 0x6D00:
        return 'instruction not supported';
      case 0x6E00:
        return 'class not supported';
      default:
        return null;
    }
  }
}

export enum IcaoAccessFailure {
  WRONG_KEY,
  UNSUPPORTED,
  PROTOCOL_ERROR
}

export class IcaoAccessException extends Error {
  readonly reason: IcaoAccessFailure;
  readonly statusWord: number | null;

  constructor(reason: IcaoAccessFailure, message: string, statusWord: number | null = null) {
    super(message);
    this.name = 'IcaoAccessException';
    this.reason = reason;
    this.statusWord = statusWord;
  }
}

export class IcaoSecureMessagingException extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'IcaoSecureMessagingException';
  }
}

export class CommandApdu {
  readonly cla: number;
  readonly ins: number;
  readonly p1: number;
  readonly p2: number;
  readonly data: Uint8Array;
  readonly le: number | null;

  constructor(
    cla: number,
    ins: number,
    p1: number,
    p2: number,
    data: Uint8Array | null = null,
    le: number | null = null
  ) {
    this.cla = cla;
    this.ins = ins;
    this.p1 = p1;
    this.p2 = p2;
    this.data = data === null ? new Uint8Array(0) : data.slice();
    this.le = le;
    if (this.data.length > 0xFFFF) {
      throw new Error('APDU data too long');
    }
    if (le !== null && (le < 1 || le > 0x10000)) {
      throw new Error('APDU Le out of range');
    }
  }

  static parse(bytes: Uint8Array): CommandApdu {
    const length = bytes.length;
    if (length < 4) {
      throw new FormatException('A command has a four byte header');
    }
    const cla = bytes[0];
    const ins = bytes[1];
    const p1 = bytes[2];
    const p2 = bytes[3];
    if (length === 4) {
      return new CommandApdu(cla, ins, p1, p2);
    }
    const first = bytes[4];
    if (length === 5) {
      return new CommandApdu(cla, ins, p1, p2, null, first === 0 ? 256 : first);
    }
    if (first !== 0) {
      const end = 5 + first;
      if (length === end) {
        return new CommandApdu(cla, ins, p1, p2, bytes.subarray(5, end));
      }
      if (length === end + 1) {
        const le = bytes[end];
        return new CommandApdu(cla, ins, p1, p2, bytes.subarray(5, end), le === 0 ? 256 : le);
      }
      throw new FormatException('Lc does not match the length');
    }
    if (length < 7) {
      throw new FormatException('Truncated length field');
    }
    const value = (bytes[5] << 8) | bytes[6];
    if (length === 7) {
      return new CommandApdu(cla, ins, p1, p2, null, value === 0 ? 0x10000 : value);
    }
    const end = 7 + value;
    if (value === 0 || (length !== end && length !== end + 2)) {
      throw new FormatException('Lc does not match the length');
    }
    if (length === end) {
      return new CommandApdu(cla, ins, p1, p2, bytes.subarray(7, end));
    }
    const le = (bytes[end] << 8) | bytes[end + 1];
    return new CommandApdu(
      cla, ins, p1, p2, bytes.subarray(7, end), le === 0 ? 0x10000 : le
    );
  }

  get isExtended(): boolean {
    return this.data.length > 255 || (this.le !== null && this.le > 256);
  }

  withLe(le: number): CommandApdu {
    return new CommandApdu(this.cla, this.ins, this.p1, this.p2, this.data, le);
  }

  toBytes(): Uint8Array {
    const bytes: number[] = [this.cla, this.ins, this.p1, this.p2];
    const extended = this.isExtended;
    if (extended) {
      bytes.push(0);
    }
    if (this.data.length > 0) {
      const lf = lengthField(this.data.length, extended);
      for (let i = 0; i < lf.length; i++) {
        bytes.push(lf[i]);
      }
      for (let i = 0; i < this.data.length; i++) {
        bytes.push(this.data[i]);
      }
    }
    if (this.le !== null) {
      const lf = lengthField(this.le, extended);
      for (let i = 0; i < lf.length; i++) {
        bytes.push(lf[i]);
      }
    }
    return new Uint8Array(bytes);
  }
}

function lengthField(length: number, extended: boolean): number[] {
  if (extended) {
    return [(length >> 8) & 0xFF, length & 0xFF];
  }
  return [length & 0xFF];
}

export class ResponseApdu {
  readonly data: Uint8Array;
  readonly statusWord: number;

  constructor(data: Uint8Array, statusWord: number) {
    this.data = data;
    this.statusWord = statusWord;
  }

  static fromBytes(bytes: Uint8Array): ResponseApdu {
    if (bytes.length < 2) {
      throw new FormatException('A response carries at least two status bytes: ' + hexString(bytes));
    }
    const end = bytes.length - 2;
    return new ResponseApdu(
      bytes.slice(0, end),
      (bytes[end] << 8) | bytes[end + 1]
    );
  }

  get sw1(): number {
    return (this.statusWord >> 8) & 0xFF;
  }

  get sw2(): number {
    return this.statusWord & 0xFF;
  }

  get isSuccess(): boolean {
    return this.statusWord === 0x9000;
  }
}
