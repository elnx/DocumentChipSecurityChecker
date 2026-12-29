// EF.SOD CMS signature verification and optional full Passive Authentication.

import { sameBytes } from './bytes';
import { FormatException } from './asn1';
import { SignedData } from './cms';
import { DataGroup, LdsSecurityObject } from './lds';
import { Tlv } from './tlv';

export class ParsedSodForPa {
  readonly signed: SignedData;
  readonly security: LdsSecurityObject;
  readonly cmsSignatureValid: boolean;
  readonly cmsFailure: string | null;

  constructor(
    signed: SignedData,
    security: LdsSecurityObject,
    cmsSignatureValid: boolean,
    cmsFailure: string | null
  ) {
    this.signed = signed;
    this.security = security;
    this.cmsSignatureValid = cmsSignatureValid;
    this.cmsFailure = cmsFailure;
  }

  verifyDataGroupHash(group: DataGroup, dgBytes: Uint8Array): boolean {
    return this.security.verifyDataGroupHash(group, dgBytes);
  }
}

export class PassiveAuthSummary {
  readonly cmsSignatureValid: boolean;
  readonly fullPassiveAuthPerformed: boolean;
  readonly expectedGroups: string[];
  readonly verifiedGroups: string[];
  readonly mismatchedGroups: string[];
  readonly unreadableGroups: string[];
  readonly failure: string | null;

  constructor(
    cmsSignatureValid: boolean,
    fullPassiveAuthPerformed: boolean,
    expectedGroups: string[] = [],
    verifiedGroups: string[] = [],
    mismatchedGroups: string[] = [],
    unreadableGroups: string[] = [],
    failure: string | null = null
  ) {
    this.cmsSignatureValid = cmsSignatureValid;
    this.fullPassiveAuthPerformed = fullPassiveAuthPerformed;
    this.expectedGroups = expectedGroups;
    this.verifiedGroups = verifiedGroups;
    this.mismatchedGroups = mismatchedGroups;
    this.unreadableGroups = unreadableGroups;
    this.failure = failure;
  }

  get isValid(): boolean {
    if (!this.cmsSignatureValid || this.mismatchedGroups.length > 0) {
      return false;
    }
    if (this.fullPassiveAuthPerformed) {
      return this.verifiedGroups.length > 0 && this.unreadableGroups.length === 0;
    }
    return true;
  }
}

export class PassiveAuthOptions {
  sodBytes: Uint8Array;
  dataGroups: Map<number, Uint8Array> = new Map<number, Uint8Array>();
  unreadableGroups: string[] = [];
  fullPassiveAuth: boolean;

  constructor(sodBytes: Uint8Array, fullPassiveAuth: boolean) {
    this.sodBytes = sodBytes;
    this.fullPassiveAuth = fullPassiveAuth;
  }
}

export function parseAndVerifySodCms(sodBytes: Uint8Array): ParsedSodForPa {
  const outer = Tlv.parse(sodBytes);
  const cmsBytes = outer.tag === 0x77 ? outer.value.slice() : sodBytes;
  const signed = SignedData.parse(cmsBytes);
  const security = LdsSecurityObject.parse(signed.content);

  if (signed.signers.length === 0) {
    return new ParsedSodForPa(
      signed, security, false, 'EF.SOD has no CMS SignerInfo'
    );
  }

  const signer = signed.signers[0];
  const cert = signed.certificateOf(signer);
  if (cert === null) {
    return new ParsedSodForPa(
      signed, security, false, 'Document Signer certificate not found for SignerInfo'
    );
  }

  try {
    const sigValid = signer.verify(signed.contentType, signed.content, cert);
    return new ParsedSodForPa(
      signed,
      security,
      sigValid,
      sigValid ? null : 'Document Signer CMS signature does not verify'
    );
  } catch (e) {
    let message = 'CMS signature verification failed';
    if (e instanceof Error) {
      message = e.message;
    }
    return new ParsedSodForPa(signed, security, false, message);
  }
}

export function verifyEfSodPassiveAuth(options: PassiveAuthOptions): PassiveAuthSummary {
  try {
    const parsed = parseAndVerifySodCms(options.sodBytes);
    const expectedGroups: string[] = [];
    const groups = parsed.security.dataGroups();
    for (let i = 0; i < groups.length; i++) {
      expectedGroups.push(groups[i].name.toUpperCase());
    }
    expectedGroups.sort();

    const verified: string[] = [];
    const mismatched: string[] = [];
    if (options.fullPassiveAuth) {
      options.dataGroups.forEach((bytes: Uint8Array, number: number) => {
        const group = DataGroup.byNumber(number);
        if (group === null) {
          return;
        }
        const name = group.name.toUpperCase();
        if (parsed.verifyDataGroupHash(group, bytes)) {
          verified.push(name);
        } else {
          mismatched.push(name);
        }
      });
      verified.sort();
      mismatched.sort();
    }

    const sortedUnreadable = options.unreadableGroups.slice();
    sortedUnreadable.sort();
    let failure = parsed.cmsFailure;
    if (failure === null && mismatched.length > 0) {
      failure = 'Hash mismatch in ' + mismatched.join(', ');
    } else if (failure === null && options.fullPassiveAuth && sortedUnreadable.length > 0) {
      failure = 'Could not read ' + sortedUnreadable.join(', ');
    } else if (failure === null && options.fullPassiveAuth && verified.length === 0) {
      failure = 'No data groups were verified';
    }

    return new PassiveAuthSummary(
      parsed.cmsSignatureValid,
      options.fullPassiveAuth,
      expectedGroups,
      verified,
      mismatched,
      sortedUnreadable,
      failure
    );
  } catch (e) {
    let message = 'unknown error';
    if (e instanceof Error) {
      message = e.message;
    }
    return new PassiveAuthSummary(
      false,
      options.fullPassiveAuth,
      [],
      [],
      [],
      [],
      'EF.SOD parse error: ' + message
    );
  }
}
