// CMS SignedData (RFC 5652) parsing and SignerInfo signature verification.

import { concatBytes, sameBytes } from './bytes';
import { FormatException } from './asn1';
import { DsCertificateInfo, IcaoName, parseX509Certificate } from './cert';
import { HashAlgorithm } from './hash';
import { verifySignature } from './signature';
import { Tlv, parseUntrusted } from './tlv';

const OID_SIGNED_DATA = '1.2.840.113549.1.7.2';

export class SignedData {
  readonly contentType: string;
  readonly content: Uint8Array;
  readonly certificates: DsCertificateInfo[];
  readonly signers: SignerInfo[];

  private constructor(
    contentType: string,
    content: Uint8Array,
    certificates: DsCertificateInfo[],
    signers: SignerInfo[]
  ) {
    this.contentType = contentType;
    this.content = content;
    this.certificates = certificates;
    this.signers = signers;
  }

  static parse(bytes: Uint8Array): SignedData {
    return parseUntrusted((): SignedData => SignedData.parseUnchecked(bytes));
  }

  private static parseUnchecked(bytes: Uint8Array): SignedData {
    const info = Tlv.parse(bytes).children;
    if (info.length !== 2 || info[0].objectIdentifier !== OID_SIGNED_DATA) {
      throw new FormatException('Not a CMS SignedData');
    }
    const wrapperChildren = info[1].children;
    if (wrapperChildren.length === 0) {
      throw new FormatException('Missing SignedData wrapper');
    }
    const fields = wrapperChildren[0].children;
    if (fields.length < 4) {
      throw new FormatException('Truncated SignedData');
    }
    const encapsulated = fields[2].children;
    if (encapsulated.length < 2) {
      throw new FormatException('Detached content');
    }
    const contentType = encapsulated[0].objectIdentifier;
    const wrapped = encapsulated[1].children;
    if (wrapped.length === 0) {
      throw new FormatException('Detached content');
    }
    const content = octets(wrapped[0]);
    const certificates: DsCertificateInfo[] = [];
    let index = 3;
    if (fields[index].tag === 0xA0) {
      const certChildren = fields[index].children;
      for (let i = 0; i < certChildren.length; i++) {
        if (certChildren[i].tag !== 0x30) {
          continue;
        }
        try {
          certificates.push(parseX509Certificate(certChildren[i].encoded.slice()));
        } catch (e) {
          // A certificate this package cannot read: keep looking among the others.
        }
      }
      index++;
    }
    if (index < fields.length && fields[index].tag === 0xA1) {
      index++;
    }
    if (index >= fields.length) {
      throw new FormatException('No signer');
    }
    const signers: SignerInfo[] = [];
    const signerElements = fields[index].children;
    for (let i = 0; i < signerElements.length; i++) {
      signers.push(SignerInfo.parse(signerElements[i]));
    }
    return new SignedData(contentType, content, certificates, signers);
  }

  certificateOf(signer: SignerInfo, others: DsCertificateInfo[] = []): DsCertificateInfo | null {
    for (let i = 0; i < this.certificates.length; i++) {
      if (signer.identifies(this.certificates[i])) {
        return this.certificates[i];
      }
    }
    for (let i = 0; i < others.length; i++) {
      if (signer.identifies(others[i])) {
        return others[i];
      }
    }
    return null;
  }
}

function octets(string: Tlv): Uint8Array {
  if (string.tag === 0x04) {
    return string.value.slice();
  }
  if (string.tag === 0x24) {
    const pieces: Uint8Array[] = [];
    const children = string.children;
    for (let i = 0; i < children.length; i++) {
      pieces.push(octets(children[i]));
    }
    return concatBytes(pieces);
  }
  throw new FormatException('Content is no OCTET STRING');
}

export class SignerInfo {
  readonly issuer: IcaoName | null;
  readonly serialNumber: bigint | null;
  readonly keyIdentifier: Uint8Array | null;
  readonly digest: HashAlgorithm;
  readonly signedAttributes: Tlv | null;
  readonly signatureAlgorithm: Tlv;
  readonly signature: Uint8Array;

  private constructor(
    issuer: IcaoName | null,
    serialNumber: bigint | null,
    keyIdentifier: Uint8Array | null,
    digest: HashAlgorithm,
    signedAttributes: Tlv | null,
    signatureAlgorithm: Tlv,
    signature: Uint8Array
  ) {
    this.issuer = issuer;
    this.serialNumber = serialNumber;
    this.keyIdentifier = keyIdentifier;
    this.digest = digest;
    this.signedAttributes = signedAttributes;
    this.signatureAlgorithm = signatureAlgorithm;
    this.signature = signature;
  }

  static parse(info: Tlv): SignerInfo {
    const fields = info.children;
    if (fields.length < 5) {
      throw new FormatException('Truncated SignerInfo');
    }
    const id = fields[1];
    const digestOid = fields[2].children[0].objectIdentifier;
    const digest = HashAlgorithm.fromObjectIdentifier(digestOid);
    if (digest === null) {
      throw new FormatException('Unsupported digest ' + digestOid);
    }
    let index = 3;
    let attributes: Tlv | null = null;
    if (fields[index].tag === 0xA0) {
      attributes = fields[index];
      index++;
    }
    const identifier = id.children;
    let issuer: IcaoName | null = null;
    let serial: bigint | null = null;
    let keyId: Uint8Array | null = null;
    if (id.tag === 0x30) {
      if (identifier.length < 2) {
        throw new FormatException('Malformed IssuerAndSerialNumber');
      }
      issuer = IcaoName.fromTlv(identifier[0]);
      serial = identifier[1].integer;
    } else if (id.tag === 0x80) {
      keyId = id.value.slice();
    }
    if (index + 1 >= fields.length) {
      throw new FormatException('Truncated SignerInfo');
    }
    const signatureAlgorithm = Tlv.parse(fields[index].encoded.slice());
    const signature = fields[index + 1].value.slice();
    return new SignerInfo(
      issuer, serial, keyId, digest, attributes, signatureAlgorithm, signature
    );
  }

  identifies(certificate: DsCertificateInfo): boolean {
    if (this.keyIdentifier !== null) {
      const subjectKey = certificate.subjectKeyIdentifier;
      return subjectKey !== null && sameBytes(subjectKey, this.keyIdentifier);
    }
    return this.serialNumber !== null && this.issuer !== null &&
      certificate.serialNumber === this.serialNumber &&
      certificate.issuerName.matches(this.issuer);
  }

  verify(contentType: string, content: Uint8Array, certificate: DsCertificateInfo): boolean {
    return parseUntrusted((): boolean =>
      this.verifyUnchecked(contentType, content, certificate));
  }

  private verifyUnchecked(
    contentType: string,
    content: Uint8Array,
    certificate: DsCertificateInfo
  ): boolean {
    let signed: Uint8Array;
    const attributes = this.signedAttributes;
    if (attributes === null) {
      signed = content;
    } else {
      const values = new Map<string, Tlv>();
      const attrs = attributes.children;
      for (let i = 0; i < attrs.length; i++) {
        const parts = attrs[i].children;
        if (parts.length !== 2) {
          continue;
        }
        const set = parts[1].children;
        if (set.length > 0) {
          values.set(parts[0].objectIdentifier, set[0]);
        }
      }
      const type = values.get('1.2.840.113549.1.9.3');
      const messageDigest = values.get('1.2.840.113549.1.9.4');
      if (type === undefined || messageDigest === undefined ||
        type.objectIdentifier !== contentType ||
        !sameBytes(messageDigest.value, this.digest.digest(content))) {
        return false;
      }
      signed = attributes.encoded.slice();
      signed[0] = 0x31;
    }
    if (certificate.publicKey === null) {
      throw new FormatException('Unsupported public key');
    }
    return verifySignature(
      certificate.publicKey,
      this.signatureAlgorithm,
      signed,
      this.signature,
      this.digest
    );
  }
}
