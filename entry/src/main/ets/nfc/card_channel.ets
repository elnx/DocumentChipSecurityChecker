// CardChannel: T=0 status word handling and ISO 7816-4 READ BINARY.

import {
  CardException,
  CardTransport,
  CommandApdu,
  ResponseApdu
} from './apdu';
import { FormatException } from '../core/asn1';

export class CardChannel {
  private readonly transport: CardTransport;

  constructor(transport: CardTransport) {
    this.transport = transport;
  }

  async send(command: CommandApdu): Promise<ResponseApdu> {
    let response = await this.exchange(command);
    if (response.sw1 === 0x6C) {
      response = await this.exchange(command.withLe(lengthOf(response.sw2)));
    }
    if (response.sw1 !== 0x61) {
      return response;
    }
    const chunks: Uint8Array[] = [];
    let rounds = 0;
    while (response.sw1 === 0x61) {
      rounds++;
      if (rounds > 64) {
        throw new CardException('GET RESPONSE', response.statusWord);
      }
      chunks.push(response.data);
      response = await this.exchange(
        new CommandApdu(0x00, 0xC0, 0x00, 0x00, null, lengthOf(response.sw2))
      );
    }
    chunks.push(response.data);
    return new ResponseApdu(concatChunks(chunks), response.statusWord);
  }

  async expect(command: CommandApdu, name: string): Promise<Uint8Array> {
    const response = await this.send(command);
    if (!response.isSuccess) {
      throw new CardException(name, response.statusWord);
    }
    return response.data;
  }

  async selectFile(fileId: number): Promise<void> {
    await this.expect(
      new CommandApdu(0x00, 0xA4, 0x02, 0x0C, new Uint8Array([(fileId >> 8) & 0xFF, fileId & 0xFF])),
      'SELECT FILE ' + fileId.toString(16).toUpperCase()
    );
  }

  async readBinary(offset: number, length: number): Promise<Uint8Array> {
    const odd = offset > 0x7FFF;
    const response = await this.send(
      readCommand(offset, odd ? length + wrapperSize(length) : length)
    );
    if (!response.isSuccess) {
      throw new CardException('READ BINARY at ' + offset, response.statusWord);
    }
    return odd ? unwrapOddRead(response.data) : response.data;
  }

  private async exchange(command: CommandApdu): Promise<ResponseApdu> {
    const bytes = await this.transport.transmit(command.toBytes());
    return ResponseApdu.fromBytes(bytes);
  }
}

function lengthOf(byte: number): number {
  return byte === 0 ? 256 : byte;
}

function concatChunks(chunks: Uint8Array[]): Uint8Array {
  let total = 0;
  for (let i = 0; i < chunks.length; i++) {
    total += chunks[i].length;
  }
  const out = new Uint8Array(total);
  let offset = 0;
  for (let i = 0; i < chunks.length; i++) {
    out.set(chunks[i], offset);
    offset += chunks[i].length;
  }
  return out;
}

function readCommand(offset: number, le: number): CommandApdu {
  if (offset <= 0x7FFF) {
    return new CommandApdu(0x00, 0xB0, (offset >> 8) & 0xFF, offset & 0xFF, null, le);
  }
  const data: number[] = [0x54];
  if (offset > 0xFFFF) {
    data.push(3, (offset >> 16) & 0xFF);
  } else {
    data.push(2);
  }
  data.push((offset >> 8) & 0xFF, offset & 0xFF);
  return new CommandApdu(0x00, 0xB1, 0x00, 0x00, new Uint8Array(data), le);
}

function wrapperSize(length: number): number {
  if (length < 0x80) {
    return 2;
  }
  return length < 0x100 ? 3 : 4;
}

function unwrapOddRead(answer: Uint8Array): Uint8Array {
  if (answer.length === 0) {
    return answer;
  }
  if (answer[0] !== 0x53 || answer.length < 2) {
    throw new FormatException('READ BINARY B1 did not answer with tag 53');
  }
  let start = 2;
  let length = answer[1];
  if (length > 0x80) {
    const count = length & 0x7F;
    if (count > 3 || answer.length < 2 + count) {
      throw new FormatException('Unsupported length in tag 53');
    }
    length = 0;
    for (let i = 0; i < count; i++) {
      length = (length << 8) | answer[2 + i];
    }
    start += count;
  } else if (length === 0x80) {
    throw new FormatException('Unsupported length in tag 53');
  }
  if (start + length > answer.length) {
    throw new FormatException('Tag 53 runs past the answer');
  }
  return answer.subarray(start, start + length);
}
