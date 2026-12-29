// PACE (ICAO 9303 part 11) with Generic Mapping or Chip Authentication Mapping.

import { CardChannel } from './card_channel';
import {
  CommandApdu,
  IcaoAccessException,
  IcaoAccessFailure
} from './apdu';
import { Agreement } from '../core/agreement';
import { SymmetricCipher } from '../core/cipher';
import { DomainParameters } from '../core/named_params';
import { IcaoAccessKey } from '../core/mrz';
import {
  concatBytes,
  sameBytes,
  unsignedBigInt
} from '../core/bytes';
import { unpadIso9797 } from '../core/cipher';
import { FormatException } from '../core/asn1';
import { Tlv, tlv, encodeObjectIdentifier } from '../core/tlv';
import { SecureMessaging } from './secure_messaging';
import { PaceInfo, PaceMapping } from './security_infos';

export class PaceResult {
  readonly session: SecureMessaging;
  readonly info: PaceInfo;
  readonly chipMappingKey: Uint8Array;
  readonly chipAuthenticationData: Uint8Array | null;

  constructor(
    session: SecureMessaging,
    info: PaceInfo,
    chipMappingKey: Uint8Array,
    chipAuthenticationData: Uint8Array | null
  ) {
    this.session = session;
    this.info = info;
    this.chipMappingKey = chipMappingKey;
    this.chipAuthenticationData = chipAuthenticationData;
  }
}

export async function performPace(
  raw: CardChannel,
  key: IcaoAccessKey,
  info: PaceInfo,
  domainParameters: DomainParameters,
  mappingKey: bigint | null = null,
  agreementKey: bigint | null = null
): Promise<PaceResult> {
  const cipher = info.cipher;
  if (cipher === null) {
    throw new IcaoAccessException(IcaoAccessFailure.UNSUPPORTED, 'Unknown PACE cipher');
  }
  const oid = info.objectIdentifier;
  const base = Agreement.over(domainParameters);

  const setupParts: Uint8Array[] = [
    tlv(0x80, encodeObjectIdentifier(oid)),
    tlv(0x83, new Uint8Array([key.paceReference]))
  ];
  if (info.parameterId !== null) {
    setupParts.push(tlv(0x84, new Uint8Array([info.parameterId])));
  }
  const setUp = await raw.send(new CommandApdu(
    0x00, 0x22, 0xC1, 0xA4, concatBytes(setupParts)
  ));
  if (!setUp.isSuccess) {
    throw new IcaoAccessException(
      IcaoAccessFailure.UNSUPPORTED,
      'The chip refused to start PACE',
      setUp.statusWord
    );
  }

  const passwordKey = cipher.deriveKey(key.paceSecret, 3);
  const encryptedNonce = await step(raw, new Uint8Array(0), 0x80);
  const nonce = unsignedBigInt(cipher.decrypt(passwordKey, encryptedNonce));

  const mappingPair = mappingKey === null
    ? base.generateKeyPair()
    : new AgreementKeyPairLocal(mappingKey, base.publicKey(mappingKey));
  const chipMapping = await step(raw, tlv(0x81, mappingPair.publicKey), 0x82);
  if (sameBytes(chipMapping, mappingPair.publicKey)) {
    throw new IcaoAccessException(
      IcaoAccessFailure.PROTOCOL_ERROR,
      'The chip echoed the mapping key'
    );
  }
  let mapped: Agreement;
  try {
    mapped = base.mapGeneric(nonce, mappingPair.privateKey, chipMapping);
  } catch (e) {
    let message = 'Invalid mapping key';
    if (e instanceof Error) {
      message = 'Invalid mapping key: ' + e.message;
    }
    throw new IcaoAccessException(IcaoAccessFailure.PROTOCOL_ERROR, message);
  }

  const agreementPair = agreementKey === null
    ? mapped.generateKeyPair()
    : new AgreementKeyPairLocal(agreementKey, mapped.publicKey(agreementKey));
  const chipAgreement = await step(raw, tlv(0x83, agreementPair.publicKey), 0x84);
  if (sameBytes(chipAgreement, agreementPair.publicKey)) {
    throw new IcaoAccessException(
      IcaoAccessFailure.PROTOCOL_ERROR,
      'The chip echoed the agreement key'
    );
  }
  let secret: Uint8Array;
  try {
    secret = mapped.sharedSecret(agreementPair.privateKey, chipAgreement);
  } catch (e) {
    let message = 'Invalid agreement key';
    if (e instanceof Error) {
      message = 'Invalid agreement key: ' + e.message;
    }
    throw new IcaoAccessException(IcaoAccessFailure.PROTOCOL_ERROR, message);
  }
  const encryptionKey = cipher.deriveKey(secret, 1);
  const macKey = cipher.deriveKey(secret, 2);

  const token = cipher.authenticationToken(
    macKey,
    mapped.publicKeyDataObject(oid, chipAgreement)
  );
  const answer = await raw.send(new CommandApdu(
    0x00, 0x86, 0x00, 0x00, tlv(0x7C, tlv(0x85, token)), 256
  ));
  if (!answer.isSuccess) {
    throw new IcaoAccessException(
      IcaoAccessFailure.WRONG_KEY,
      'The chip refused the ' + (key.paceReference === 2 ? 'CAN' : 'MRZ'),
      answer.statusWord
    );
  }
  const objects = dynamicData(answer.data);
  const chipToken = objects.get(0x86);
  const expected = cipher.authenticationToken(
    macKey,
    mapped.publicKeyDataObject(oid, agreementPair.publicKey)
  );
  if (chipToken === undefined || !sameBytes(chipToken, expected)) {
    throw new IcaoAccessException(
      IcaoAccessFailure.PROTOCOL_ERROR,
      'The chip authentication token does not hold'
    );
  }

  let chipData: Uint8Array | null = null;
  if (info.mapping === PaceMapping.CHIP_AUTHENTICATION) {
    const encrypted = objects.get(0x8A);
    if (encrypted === undefined) {
      throw new IcaoAccessException(
        IcaoAccessFailure.PROTOCOL_ERROR,
        'Chip Authentication Mapping sent no authentication data'
      );
    }
    const ff = new Uint8Array(cipher.blockSize);
    ff.fill(0xFF);
    const iv = cipher.encryptBlock(encryptionKey, ff);
    try {
      chipData = unpadIso9797(cipher.decrypt(encryptionKey, encrypted, iv));
    } catch (e) {
      throw new IcaoAccessException(
        IcaoAccessFailure.PROTOCOL_ERROR,
        'Undecipherable chip authentication data'
      );
    }
  }

  return new PaceResult(
    SecureMessaging.fromZero(raw, cipher, encryptionKey, macKey),
    info,
    chipMapping,
    chipData
  );
}

class AgreementKeyPairLocal {
  readonly privateKey: bigint;
  readonly publicKey: Uint8Array;

  constructor(privateKey: bigint, publicKey: Uint8Array) {
    this.privateKey = privateKey;
    this.publicKey = publicKey;
  }
}

async function step(
  raw: CardChannel,
  content: Uint8Array,
  answerTag: number
): Promise<Uint8Array> {
  const response = await raw.send(new CommandApdu(
    0x10, 0x86, 0x00, 0x00, tlv(0x7C, content), 256
  ));
  if (!response.isSuccess) {
    throw new IcaoAccessException(
      IcaoAccessFailure.PROTOCOL_ERROR,
      'GENERAL AUTHENTICATE failed',
      response.statusWord
    );
  }
  const objects = dynamicData(response.data);
  const found = objects.get(answerTag);
  if (found === undefined) {
    throw new IcaoAccessException(
      IcaoAccessFailure.PROTOCOL_ERROR,
      'GENERAL AUTHENTICATE answered without the expected object'
    );
  }
  return found;
}

function dynamicData(data: Uint8Array): Map<number, Uint8Array> {
  try {
    const outer = Tlv.parse(data);
    if (outer.tag !== 0x7C) {
      throw new FormatException('No 7C');
    }
    const map = new Map<number, Uint8Array>();
    const children = outer.children;
    for (let i = 0; i < children.length; i++) {
      map.set(children[i].tag, children[i].value.slice());
    }
    return map;
  } catch (e) {
    throw new IcaoAccessException(
      IcaoAccessFailure.PROTOCOL_ERROR,
      'Malformed GENERAL AUTHENTICATE answer'
    );
  }
}
