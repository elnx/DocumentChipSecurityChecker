// Minimal, privacy-first eMRTD reader: PACE/BAC session, reads EF.SOD (and
// optionally DG15 / all data groups for full Passive Authentication).

import {
  CardException,
  CardTransport,
  CommandApdu,
  IcaoAccessException,
  IcaoAccessFailure
} from './apdu';
import { CardChannel } from './card_channel';
import { SecureMessaging } from './secure_messaging';
import { performBac } from './bac';
import { performPace } from './pace';
import { PaceInfo, SecurityInfos } from './security_infos';
import { IcaoAccessKey } from '../core/mrz';
import { FormatException } from '../core/asn1';
import { Tlv } from '../core/tlv';
import { DataGroup } from '../core/lds';
import {
  ParsedSodForPa,
  PassiveAuthSummary,
  parseAndVerifySodCms
} from '../core/passive_auth';
import { Dg15Status } from '../core/vulnerability_checker';

export const APPLICATION_AID: number[] = [0xA0, 0x00, 0x00, 0x02, 0x47, 0x10, 0x01];
export const EF_CARD_ACCESS_FILE_ID = 0x011C;
export const EF_SOD_FILE_ID = 0x011D;

const MAX_SOD_SIZE = 64 * 1024;
const MAX_DG_SIZE = 1024 * 1024;
const READ_BLOCK_SIZE = 0xDF;
const ODD_BLOCK_SIZE = 0xD0;

export type EfSodStatusCallback = (status: string) => void;

export class PassportScanResult {
  readonly sodBytes: Uint8Array;
  readonly dg15Bytes: Uint8Array | null;
  readonly dg15ReadStatus: Dg15Status | null;
  readonly dg15ReadError: string | null;
  readonly dg15HashVerified: boolean | null;
  readonly passiveAuthSummary: PassiveAuthSummary | null;

  constructor(
    sodBytes: Uint8Array,
    dg15Bytes: Uint8Array | null = null,
    dg15ReadStatus: Dg15Status | null = null,
    dg15ReadError: string | null = null,
    dg15HashVerified: boolean | null = null,
    passiveAuthSummary: PassiveAuthSummary | null = null
  ) {
    this.sodBytes = sodBytes;
    this.dg15Bytes = dg15Bytes;
    this.dg15ReadStatus = dg15ReadStatus;
    this.dg15ReadError = dg15ReadError;
    this.dg15HashVerified = dg15HashVerified;
    this.passiveAuthSummary = passiveAuthSummary;
  }
}

class SessionKeyPair {
  readonly session: SecureMessaging;
  readonly usedPace: boolean;

  constructor(session: SecureMessaging, usedPace: boolean) {
    this.session = session;
    this.usedPace = usedPace;
  }
}

export class EfSodReader {
  private readonly transport: CardTransport;

  constructor(transport: CardTransport) {
    this.transport = transport;
  }

  async readEfSodOnly(
    accessKey: IcaoAccessKey,
    onStatus: EfSodStatusCallback | null = null
  ): Promise<Uint8Array> {
    const rawChannel = new CardChannel(this.transport);
    if (onStatus !== null) {
      onStatus('Establishing secure session (PACE/BAC)...');
    }
    const established = await this.establishSession(rawChannel, accessKey);
    const secureChannel = new CardChannel(established.session);

    if (established.usedPace) {
      await secureChannel.expect(
        new CommandApdu(0x00, 0xA4, 0x04, 0x0C, new Uint8Array(APPLICATION_AID)),
        'SELECT eMRTD APPLICATION'
      );
    }
    if (onStatus !== null) {
      onStatus('Reading EF.SOD (011D) only...');
    }
    return this.readFile(secureChannel, EF_SOD_FILE_ID);
  }

  async readPassportForCheck(
    accessKey: IcaoAccessKey,
    checkDg15: boolean = false,
    fullPassiveAuth: boolean = false,
    onStatus: EfSodStatusCallback | null = null
  ): Promise<PassportScanResult> {
    const rawChannel = new CardChannel(this.transport);
    if (onStatus !== null) {
      onStatus('Establishing secure session (PACE/BAC)...');
    }
    const established = await this.establishSession(rawChannel, accessKey);
    const secureChannel = new CardChannel(established.session);

    if (established.usedPace) {
      await secureChannel.expect(
        new CommandApdu(0x00, 0xA4, 0x04, 0x0C, new Uint8Array(APPLICATION_AID)),
        'SELECT eMRTD APPLICATION'
      );
    }

    if (onStatus !== null) {
      onStatus('Reading EF.SOD (011D)...');
    }
    const sodBytes = await this.readFile(secureChannel, EF_SOD_FILE_ID);

    if (!checkDg15 && !fullPassiveAuth) {
      return new PassportScanResult(sodBytes);
    }

    let parsedSod: ParsedSodForPa;
    try {
      parsedSod = parseAndVerifySodCms(sodBytes);
    } catch (e) {
      let message = 'unknown error';
      if (e instanceof Error) {
        message = e.message;
      }
      const pa = fullPassiveAuth
        ? new PassiveAuthSummary(
          false, true, [], [], [], [], 'EF.SOD parse error: ' + message
        )
        : null;
      return new PassportScanResult(
        sodBytes,
        null,
        checkDg15 ? Dg15Status.READ_ERROR : null,
        checkDg15 ? 'EF.SOD parse failed: ' + message : null,
        null,
        pa
      );
    }

    const listed = parsedSod.security.dataGroups();
    let dg15Bytes: Uint8Array | null = null;
    let dg15ReadStatus: Dg15Status | null = null;
    let dg15ReadError: string | null = null;
    let dg15HashVerified: boolean | null = null;
    let passiveAuthSummary: PassiveAuthSummary | null = null;

    if (fullPassiveAuth) {
      const dgChannel = new CardChannel(established.session);
      const sorted = listed.slice();
      sorted.sort((a: DataGroup, b: DataGroup): number => a.fileId - b.fileId);
      const expectedNames: string[] = [];
      for (let i = 0; i < sorted.length; i++) {
        expectedNames.push(sorted[i].name.toUpperCase());
      }
      const verified: string[] = [];
      const mismatched: string[] = [];
      const unreadable: string[] = [];

      for (let i = 0; i < sorted.length; i++) {
        const dg = sorted[i];
        const dgName = dg.name.toUpperCase();
        if (onStatus !== null) {
          onStatus('Passive Auth: reading ' + dgName + ' (' + (i + 1) + '/' + sorted.length + ')...');
        }
        let dgRaw: Uint8Array | null = null;
        try {
          dgRaw = await this.readFile(dgChannel, dg.fileId, MAX_DG_SIZE);
          const hashOk = parsedSod.verifyDataGroupHash(dg, dgRaw);
          if (hashOk) {
            verified.push(dgName);
          } else {
            mismatched.push(dgName);
          }
          if (checkDg15 && dg.number === 15) {
            dg15Bytes = dgRaw.slice();
            dg15ReadStatus = Dg15Status.PARSED;
            dg15HashVerified = hashOk;
          }
        } catch (e) {
          if (e instanceof CardException) {
            unreadable.push(dgName);
            if (checkDg15 && dg.number === 15) {
              dg15ReadStatus = Dg15Status.READ_ERROR;
              dg15ReadError = e.message;
            }
          } else {
            throw new Error(e instanceof Error ? e.message : 'Data group read failed');
          }
        } finally {
          if (dgRaw !== null) {
            dgRaw.fill(0);
          }
        }
      }

      if (checkDg15 && dg15ReadStatus === null) {
        dg15ReadStatus = Dg15Status.ABSENT;
      }
      verified.sort();
      mismatched.sort();
      unreadable.sort();
      let failure = parsedSod.cmsFailure;
      if (failure === null && mismatched.length > 0) {
        failure = 'Hash mismatch in ' + mismatched.join(', ');
      } else if (failure === null && unreadable.length > 0) {
        failure = 'Could not read ' + unreadable.join(', ');
      } else if (failure === null && verified.length === 0) {
        failure = 'No data groups were verified';
      }
      passiveAuthSummary = new PassiveAuthSummary(
        parsedSod.cmsSignatureValid,
        true,
        expectedNames,
        verified,
        mismatched,
        unreadable,
        failure
      );
    } else if (checkDg15) {
      let hasDg15 = false;
      for (let i = 0; i < listed.length; i++) {
        if (listed[i].number === 15) {
          hasDg15 = true;
        }
      }
      if (!hasDg15) {
        dg15ReadStatus = Dg15Status.ABSENT;
      } else {
        if (onStatus !== null) {
          onStatus('Reading chip public key DG15 (010F)...');
        }
        try {
          const dg15 = await this.readFile(secureChannel, 0x010F);
          dg15Bytes = dg15;
          dg15ReadStatus = Dg15Status.PARSED;
          const group = DataGroup.byNumber(15);
          dg15HashVerified = group !== null && parsedSod.verifyDataGroupHash(group, dg15);
        } catch (e) {
          dg15Bytes = null;
          dg15ReadStatus = Dg15Status.READ_ERROR;
          if (e instanceof Error) {
            dg15ReadError = e.message;
          }
        }
      }
    }

    return new PassportScanResult(
      sodBytes,
      dg15Bytes,
      dg15ReadStatus,
      dg15ReadError,
      dg15HashVerified,
      passiveAuthSummary
    );
  }

  private async establishSession(
    raw: CardChannel,
    accessKey: IcaoAccessKey
  ): Promise<SessionKeyPair> {
    const securityInfos = await this.readCardAccess(raw);
    if (securityInfos !== null) {
      const paceInfo: PaceInfo | null = securityInfos.preferredPace;
      if (paceInfo !== null) {
        const domainParams = securityInfos.domainParametersOf(paceInfo);
        if (domainParams !== null) {
          try {
            const paceResult = await performPace(raw, accessKey, paceInfo, domainParams);
            return new SessionKeyPair(paceResult.session, true);
          } catch (e) {
            if (e instanceof IcaoAccessException &&
              e.reason === IcaoAccessFailure.WRONG_KEY) {
              throw new IcaoAccessException(e.reason, e.message, e.statusWord);
            }
            // Fall back to BAC on protocol/unsupported PACE errors.
          }
        }
      }
    }

    const selected = await raw.send(new CommandApdu(
      0x00, 0xA4, 0x04, 0x0C, new Uint8Array(APPLICATION_AID)
    ));
    if (!selected.isSuccess) {
      throw new IcaoAccessException(
        IcaoAccessFailure.UNSUPPORTED,
        'No eMRTD application found on this NFC chip',
        selected.statusWord
      );
    }
    const session = await performBac(raw, accessKey);
    return new SessionKeyPair(session, false);
  }

  private async readCardAccess(raw: CardChannel): Promise<SecurityInfos | null> {
    await raw.send(new CommandApdu(0x00, 0xA4, 0x00, 0x0C, new Uint8Array([0x3F, 0x00])));
    try {
      const bytes = await this.readFile(raw, EF_CARD_ACCESS_FILE_ID);
      return SecurityInfos.parse(bytes);
    } catch (e) {
      if (e instanceof CardException || e instanceof FormatException) {
        return null;
      }
      return null;
    }
  }

  private async readFile(
    channel: CardChannel,
    fileId: number,
    maxSize: number = MAX_SOD_SIZE
  ): Promise<Uint8Array> {
    await channel.expect(
      new CommandApdu(0x00, 0xA4, 0x02, 0x0C, new Uint8Array([(fileId >> 8) & 0xFF, fileId & 0xFF])),
      'SELECT FILE ' + fileId.toString(16).padStart(4, '0').toUpperCase()
    );
    const first = await channel.send(new CommandApdu(0x00, 0xB0, 0, 0, null, 8));
    if (!first.isSuccess && first.statusWord !== 0x6282) {
      throw new CardException('READ BINARY header failed', first.statusWord);
    }
    const head = first.data;
    const size = Tlv.encodedSize(head);
    if (size === null) {
      throw new FormatException('Unreadable TLV header in EF file');
    }
    if (size > maxSize) {
      throw new FormatException('EF file too large (' + size + ' bytes)');
    }
    if (size <= head.length) {
      return head.slice(0, size);
    }

    const chunks: Uint8Array[] = [head];
    let contentLength = head.length;
    while (contentLength < size) {
      const offset = contentLength;
      const block = offset > 0x7FFF ? ODD_BLOCK_SIZE : READ_BLOCK_SIZE;
      const remaining = size - offset;
      const chunkLen = remaining < block ? remaining : block;
      const chunk = await channel.readBinary(offset, chunkLen);
      if (chunk.length === 0) {
        throw new FormatException('EF file truncated during READ BINARY');
      }
      chunks.push(chunk);
      contentLength += chunk.length;
    }
    const out = new Uint8Array(contentLength);
    let outOffset = 0;
    for (let i = 0; i < chunks.length; i++) {
      out.set(chunks[i], outOffset);
      outOffset += chunks[i].length;
    }
    return out;
  }
}
