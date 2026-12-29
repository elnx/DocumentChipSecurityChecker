// EF.SOD (tag 0x77), CMS/PKCS#7, PEM and X.509 DER auto-detection and parsing.

import {
  asciiDecode,
  base64Decode,
  sameBytes
} from './bytes';
import { Asn1Element, FormatException } from './asn1';
import { DsCertificateInfo, parseX509Certificate } from './cert';

const OID_SIGNED_DATA = '1.2.840.113549.1.7.2';

export class SodParseResult {
  readonly certificates: DsCertificateInfo[];
  readonly primaryCertificate: DsCertificateInfo;
  readonly rawSodBytes: Uint8Array | null;
  readonly sourceType: string;

  constructor(
    certificates: DsCertificateInfo[],
    primaryCertificate: DsCertificateInfo,
    rawSodBytes: Uint8Array | null,
    sourceType: string
  ) {
    this.certificates = certificates;
    this.primaryCertificate = primaryCertificate;
    this.rawSodBytes = rawSodBytes;
    this.sourceType = sourceType;
  }
}

class CertListResult {
  readonly certs: DsCertificateInfo[];
  readonly primary: DsCertificateInfo;

  constructor(certs: DsCertificateInfo[], primary: DsCertificateInfo) {
    this.certs = certs;
    this.primary = primary;
  }
}

export class SodParser {
  static readonly MAX_INPUT_BYTES: number = 512 * 1024;

  static parseAuto(input: Uint8Array): SodParseResult {
    if (input.length === 0) {
      throw new FormatException('Input data is empty');
    }
    if (input.length > SodParser.MAX_INPUT_BYTES) {
      throw new FormatException(
        'Input file is too large (' + input.length + ' bytes; max ' +
          SodParser.MAX_INPUT_BYTES + ' bytes)'
      );
    }

    if (looksLikePem(input)) {
      const asText = asciiDecode(input, true);
      const certs = SodParser.parsePemCertificates(asText);
      if (certs.length === 0) {
        throw new FormatException('No valid certificates found in PEM file');
      }
      return new SodParseResult(certs, certs[0], null, 'PEM');
    }

    if (input[0] === 0x77) {
      const detailed = parseEfSodDetailed(input);
      return new SodParseResult(detailed.certs, detailed.primary, input.slice(), 'EF.SOD');
    }

    const parsed = Asn1Element.parse(input);
    const root = parsed.element;
    if (parsed.next !== input.length) {
      throw new FormatException('Unexpected trailing bytes after DER object');
    }
    if (!root.isUniversal || root.tagNumber !== 16 || root.children.length === 0) {
      throw new FormatException('Unsupported file format (expected EF.SOD, CMS, DER, or PEM)');
    }

    const firstChild = root.children[0];
    if (firstChild.isUniversal && firstChild.tagNumber === 6 &&
      firstChild.decodeOid() === OID_SIGNED_DATA) {
      const detailed = extractCertsFromContentInfo(root);
      return new SodParseResult(detailed.certs, detailed.primary, input.slice(), 'CMS/PKCS#7');
    }

    const cert = parseX509Certificate(root.rawBytes.slice());
    return new SodParseResult([cert], cert, null, 'X.509 DER');
  }

  static parseEfSod(sodBytes: Uint8Array): DsCertificateInfo[] {
    return parseEfSodDetailed(sodBytes).certs;
  }

  static parsePemCertificates(pemText: string): DsCertificateInfo[] {
    const regex = /-----BEGIN CERTIFICATE-----([\s\S]*?)-----END CERTIFICATE-----/g;
    const certs: DsCertificateInfo[] = [];
    let match = regex.exec(pemText);
    while (match !== null) {
      let b64 = match[1].replace(/\s+/g, '');
      const der = base64Decode(b64);
      certs.push(parseX509Certificate(der));
      match = regex.exec(pemText);
    }
    return certs;
  }
}

function looksLikePem(input: Uint8Array): boolean {
  let i = 0;
  while (i < input.length && (input[i] === 0x20 || input[i] === 0x09 ||
    input[i] === 0x0A || input[i] === 0x0D)) {
    i++;
  }
  if (i >= input.length || input[i] === 0x30 || input[i] === 0x77) {
    return false;
  }
  const probeLen = input.length < 4096 ? input.length : 4096;
  const probe = asciiDecode(input.subarray(0, probeLen), true);
  return probe.includes('-----BEGIN CERTIFICATE-----');
}

function parseEfSodDetailed(sodBytes: Uint8Array): CertListResult {
  const outerParsed = Asn1Element.parse(sodBytes);
  const outer = outerParsed.element;
  if (outer.tag !== 0x77) {
    throw new FormatException(
      'Expected EF.SOD tag 0x77, got 0x' + outer.tag.toString(16)
    );
  }
  if (outerParsed.next !== sodBytes.length) {
    throw new FormatException('Unexpected trailing bytes after EF.SOD');
  }
  const ciParsed = Asn1Element.parse(outer.valueBytes);
  if (ciParsed.next !== outer.valueBytes.length) {
    throw new FormatException('Unexpected trailing bytes inside EF.SOD');
  }
  return extractCertsFromContentInfo(ciParsed.element);
}

function extractCertsFromContentInfo(contentInfo: Asn1Element): CertListResult {
  if (!contentInfo.isUniversal || contentInfo.tagNumber !== 16 ||
    contentInfo.children.length < 2) {
    throw new FormatException('Malformed CMS ContentInfo');
  }
  const contentTypeOid = contentInfo.children[0].decodeOid();
  if (contentTypeOid !== OID_SIGNED_DATA) {
    throw new FormatException(
      'Expected CMS SignedData OID ' + OID_SIGNED_DATA + ', got ' + contentTypeOid
    );
  }

  const contentWrapper = contentInfo.children[1];
  if (!contentWrapper.isContextSpecific || contentWrapper.tagNumber !== 0 ||
    contentWrapper.children.length === 0) {
    throw new FormatException('Missing SignedData [0] wrapper');
  }

  const signedData = contentWrapper.children[0];
  if (!signedData.isUniversal || signedData.tagNumber !== 16 ||
    signedData.children.length < 4) {
    throw new FormatException('Malformed CMS SignedData');
  }

  let certsSet: Asn1Element | null = null;
  let signerInfosSet: Asn1Element | null = null;
  for (let i = 0; i < signedData.children.length; i++) {
    const child = signedData.children[i];
    if (child.isContextSpecific && child.tagNumber === 0) {
      certsSet = child;
    }
  }
  const lastChild = signedData.children[signedData.children.length - 1];
  if (lastChild.isUniversal && lastChild.tagNumber === 17) {
    signerInfosSet = lastChild;
  }

  if (certsSet === null || certsSet.children.length === 0) {
    throw new FormatException('No Document Signer certificate found in EF.SOD');
  }

  const certs: DsCertificateInfo[] = [];
  for (let i = 0; i < certsSet.children.length; i++) {
    const certElem = certsSet.children[i];
    if (certElem.isUniversal && certElem.tagNumber === 16) {
      certs.push(parseX509Certificate(certElem.rawBytes.slice()));
    }
  }
  if (certs.length === 0) {
    throw new FormatException('No X.509 certificates found in EF.SOD CertificateSet');
  }

  const primary = resolveDocumentSigner(certs, signerInfosSet);
  return new CertListResult(certs, primary);
}

function resolveDocumentSigner(
  certs: DsCertificateInfo[],
  signerInfosSet: Asn1Element | null
): DsCertificateInfo {
  if (signerInfosSet !== null && signerInfosSet.children.length > 0) {
    const matches: DsCertificateInfo[] = [];
    for (let s = 0; s < signerInfosSet.children.length; s++) {
      const signerInfo = signerInfosSet.children[s];
      if (!signerInfo.isUniversal || signerInfo.tagNumber !== 16 ||
        signerInfo.children.length < 2) {
        continue;
      }
      const sid = signerInfo.children[1];
      if (sid.isUniversal && sid.tagNumber === 16 && sid.children.length >= 2) {
        const sidIssuerDer = sid.children[0].rawBytes;
        const sidSerial = sid.children[1].decodeUnsignedBigInt().toString(16).toUpperCase();
        for (let c = 0; c < certs.length; c++) {
          const cert = certs[c];
          if (cert.serialNumberHex === sidSerial &&
            sameBytes(cert.issuerDerBytes, sidIssuerDer)) {
            matches.push(cert);
          }
        }
      } else if (sid.isContextSpecific && sid.tagNumber === 0) {
        const skiHex = hexUpper(sid.valueBytes);
        for (let c = 0; c < certs.length; c++) {
          if (certs[c].subjectKeyIdentifierHex === skiHex) {
            matches.push(certs[c]);
          }
        }
      }
    }

    if (matches.length === 1) {
      return matches[0];
    }
    if (matches.length > 1) {
      throw new FormatException(
        'Ambiguous Document Signer: multiple certificates matched SignerInfo.sid'
      );
    }
    if (certs.length > 1) {
      throw new FormatException(
        'Could not match any certificate in EF.SOD to CMS SignerInfo.sid'
      );
    }
  }

  if (certs.length === 1) {
    return certs[0];
  }
  throw new FormatException('Multiple certificates in EF.SOD without a matching CMS SignerInfo');
}

function hexUpper(bytes: Uint8Array): string {
  const digits = '0123456789ABCDEF';
  let out = '';
  for (let i = 0; i < bytes.length; i++) {
    out += digits.charAt((bytes[i] >> 4) & 0x0F);
    out += digits.charAt(bytes[i] & 0x0F);
  }
  return out;
}
