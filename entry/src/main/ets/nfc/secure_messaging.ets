// ICAO 9303 part 11 secure messaging (3DES/AES, ISO 9797-1 MAC / CMAC).

import {
  CardTransport,
  CommandApdu,
  IcaoSecureMessagingException,
  ResponseApdu
} from './apdu';
import { CardChannel } from './card_channel';
import {
  SymmetricCipher,
  padIso9797,
  unpadIso9797
} from '../core/cipher';
import { concatBytes, sameBytes } from '../core/bytes';
import { FormatException } from '../core/asn1';
import { Tlv, tlv } from '../core/tlv';

export class SecureMessaging implements CardTransport {
  private readonly raw: CardChannel;
  readonly cipher: SymmetricCipher;
  private readonly encryptionKey: Uint8Array;
  private readonly macKey: Uint8Array;
  private readonly ssc: Uint8Array;

  constructor(
    raw: CardChannel,
    cipher: SymmetricCipher,
    encryptionKey: Uint8Array,
    macKey: Uint8Array,
    ssc: Uint8Array
  ) {
    if (ssc.length !== cipher.blockSize) {
      throw new Error('SSC length must match block size');
    }
    this.raw = raw;
    this.cipher = cipher;
    this.encryptionKey = encryptionKey;
    this.macKey = macKey;
    this.ssc = ssc.slice();
  }

  static fromZero(
    raw: CardChannel,
    cipher: SymmetricCipher,
    encryptionKey: Uint8Array,
    macKey: Uint8Array
  ): SecureMessaging {
    return new SecureMessaging(
      raw, cipher, encryptionKey, macKey, new Uint8Array(cipher.blockSize)
    );
  }

  getSsc(): Uint8Array {
    return this.ssc.slice();
  }

  async transmit(commandBytes: Uint8Array): Promise<Uint8Array> {
    const wrapped = this.wrap(CommandApdu.parse(commandBytes));
    const response = await this.raw.send(wrapped);
    return this.unwrap(response);
  }

  wrap(command: CommandApdu): CommandApdu {
    this.increment();
    const cla = command.cla | 0x0C;
    const header = padIso9797(
      new Uint8Array([cla, command.ins, command.p1, command.p2]),
      this.cipher.blockSize
    );

    let dataObject = new Uint8Array(0);
    if (command.data.length > 0) {
      const encrypted = this.cipher.encrypt(
        this.encryptionKey,
        padIso9797(command.data, this.cipher.blockSize),
        this.iv()
      );
      if ((command.ins & 1) === 1) {
        dataObject = tlv(0x85, encrypted);
      } else {
        const withPad = new Uint8Array(encrypted.length + 1);
        withPad[0] = 0x01;
        withPad.set(encrypted, 1);
        dataObject = tlv(0x87, withPad);
      }
    }

    const le = command.le;
    let expected = new Uint8Array(0);
    if (le !== null) {
      if (le === 0x10000) {
        expected = tlv(0x97, new Uint8Array([0, 0]));
      } else if (le > 256) {
        expected = tlv(0x97, new Uint8Array([(le >> 8) & 0xFF, le & 0xFF]));
      } else if (le === 256) {
        expected = tlv(0x97, new Uint8Array([0]));
      } else {
        expected = tlv(0x97, new Uint8Array([le]));
      }
    }

    const mac = this.cipher.macPadded(
      this.macKey,
      concatBytes([this.ssc, header, dataObject, expected])
    );
    const data = concatBytes([dataObject, expected, tlv(0x8E, mac)]);
    const extended = data.length > 255 || this.protectedSize(le ?? 0) > 256;
    return new CommandApdu(
      cla, command.ins, command.p1, command.p2, data, extended ? 0x10000 : 256
    );
  }

  private protectedSize(length: number): number {
    if (length === 0) {
      return 14;
    }
    const content = (Math.floor(length / this.cipher.blockSize) + 1) * this.cipher.blockSize + 1;
    const header = content < 0x80 ? 2 : (content < 0x100 ? 3 : 4);
    return header + content + 14;
  }

  unwrap(response: ResponseApdu): Uint8Array {
    if (response.data.length === 0) {
      if (response.sw1 === 0x90 || response.sw1 === 0x61) {
        throw new IcaoSecureMessagingException('Unprotected success');
      }
      return new Uint8Array([response.sw1, response.sw2]);
    }
    this.increment();
    let objects: Tlv[];
    try {
      objects = Tlv.parseAll(response.data);
    } catch (e) {
      throw new IcaoSecureMessagingException('Malformed protected answer');
    }
    let data: Tlv | null = null;
    let status: Tlv | null = null;
    let mac: Tlv | null = null;
    for (let i = 0; i < objects.length; i++) {
      const obj = objects[i];
      if (obj.tag === 0x87 || obj.tag === 0x85) {
        if (data === null || obj.tag === 0x87) {
          data = obj;
        }
      } else if (obj.tag === 0x99) {
        status = obj;
      } else if (obj.tag === 0x8E) {
        mac = obj;
      }
    }
    if (mac === null || status === null) {
      throw new IcaoSecureMessagingException('The answer lacks its MAC or status');
    }
    const macParts: Uint8Array[] = [this.ssc];
    if (data !== null) {
      macParts.push(data.encoded);
    }
    macParts.push(status.encoded);
    const expected = this.cipher.macPadded(this.macKey, concatBytes(macParts));
    if (!sameBytes(expected, mac.value)) {
      throw new IcaoSecureMessagingException('The answer fails its MAC');
    }

    let plain = new Uint8Array(0);
    if (data !== null) {
      const value = data.value;
      if (data.tag === 0x87 && (value.length === 0 || value[0] !== 0x01)) {
        throw new IcaoSecureMessagingException('Unsupported padding');
      }
      const encrypted = data.tag === 0x87 ? value.subarray(1) : value;
      try {
        plain = unpadIso9797(this.cipher.decrypt(this.encryptionKey, encrypted, this.iv()));
      } catch (e) {
        throw new IcaoSecureMessagingException('Undecipherable answer');
      }
    }
    const statusBytes = status.value;
    if (statusBytes.length !== 2) {
      throw new IcaoSecureMessagingException('Malformed status object');
    }
    return concatBytes([plain, statusBytes]);
  }

  private iv(): Uint8Array | undefined {
    if (this.cipher.isAes) {
      return this.cipher.encryptBlock(this.encryptionKey, this.ssc);
    }
    return undefined;
  }

  private increment(): void {
    for (let i = this.ssc.length - 1; i >= 0; i--) {
      this.ssc[i] = (this.ssc[i] + 1) & 0xFF;
      if (this.ssc[i] !== 0) {
        return;
      }
    }
  }
}
