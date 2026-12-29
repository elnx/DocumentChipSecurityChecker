// Basic Access Control (ICAO 9303 part 11) over 3DES secure messaging.

import {
  CardChannel
} from './card_channel';
import {
  CommandApdu,
  IcaoAccessException,
  IcaoAccessFailure
} from './apdu';
import {
  SymmetricCipher
} from '../core/cipher';
import {
  concatBytes,
  randomBytes,
  sameBytes,
  xorBytes
} from '../core/bytes';
import { IcaoAccessKey } from '../core/mrz';
import { SecureMessaging } from './secure_messaging';

export async function performBac(
  raw: CardChannel,
  key: IcaoAccessKey,
  terminalNonce: Uint8Array | null = null,
  terminalKey: Uint8Array | null = null
): Promise<SecureMessaging> {
  const cipher = SymmetricCipher.TRIPLE_DES;
  const seed = key.bacSeed;
  const encryptionKey = cipher.deriveKey(seed, 1);
  const macKey = cipher.deriveKey(seed, 2);

  const challenge = await raw.send(new CommandApdu(0x00, 0x84, 0x00, 0x00, null, 8));
  if (!challenge.isSuccess || challenge.data.length !== 8) {
    throw new IcaoAccessException(
      IcaoAccessFailure.PROTOCOL_ERROR,
      'GET CHALLENGE failed',
      challenge.statusWord
    );
  }
  const chipNonce = challenge.data;
  const nonce = terminalNonce !== null ? terminalNonce : randomBytes(8);
  const keyPart = terminalKey !== null ? terminalKey : randomBytes(16);

  const cryptogram = cipher.encrypt(
    encryptionKey,
    concatBytes([nonce, chipNonce, keyPart])
  );
  const response = await raw.send(new CommandApdu(
    0x00,
    0x82,
    0x00,
    0x00,
    concatBytes([cryptogram, cipher.macPadded(macKey, cryptogram)]),
    40
  ));
  if (!response.isSuccess) {
    throw new IcaoAccessException(
      IcaoAccessFailure.WRONG_KEY,
      'The chip refused the MRZ',
      response.statusWord
    );
  }

  const answer = response.data;
  if (answer.length !== 40) {
    throw new IcaoAccessException(
      IcaoAccessFailure.PROTOCOL_ERROR,
      'EXTERNAL AUTHENTICATE answered with the wrong length'
    );
  }
  const chipCryptogram = answer.subarray(0, 32);
  if (!sameBytes(cipher.macPadded(macKey, chipCryptogram), answer.subarray(32))) {
    throw new IcaoAccessException(
      IcaoAccessFailure.PROTOCOL_ERROR,
      'The chip cryptogram fails its MAC'
    );
  }
  const plain = cipher.decrypt(encryptionKey, chipCryptogram);
  if (!sameBytes(plain.subarray(0, 8), chipNonce) ||
    !sameBytes(plain.subarray(8, 16), nonce)) {
    throw new IcaoAccessException(
      IcaoAccessFailure.PROTOCOL_ERROR,
      'The chip did not return the nonces'
    );
  }

  const sessionSeed = xorBytes(keyPart, plain.subarray(16));
  const ssc = concatBytes([chipNonce.subarray(4), nonce.subarray(4)]);
  return new SecureMessaging(
    raw,
    cipher,
    cipher.deriveKey(sessionSeed, 1),
    cipher.deriveKey(sessionSeed, 2),
    ssc
  );
}
