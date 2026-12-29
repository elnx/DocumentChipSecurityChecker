// Offline database of DS certificate serial numbers revoked in ICAO PKD CRLs.

import { FormatException } from './asn1';
import { WeakCertsDatabase } from './weak_certs_db';

export class RevokedCertEntry {
  readonly issuer: string;
  readonly serial: string;
  readonly revocationDate: string;

  constructor(issuer: string, serial: string, revocationDate: string) {
    this.issuer = issuer;
    this.serial = serial;
    this.revocationDate = revocationDate;
  }
}

interface RevokedCertJson {
  issuer?: string;
  serial?: string;
  revocation_date?: string;
}

interface RevokedDbJson {
  revoked_certs?: RevokedCertJson[];
  crl_count?: number;
}

export class PkdRevokedDatabase {
  readonly bySerial: Map<string, RevokedCertEntry[]>;
  readonly totalEntries: number;
  readonly crlCount: number;

  constructor(
    bySerial: Map<string, RevokedCertEntry[]>,
    totalEntries: number,
    crlCount: number
  ) {
    this.bySerial = bySerial;
    this.totalEntries = totalEntries;
    this.crlCount = crlCount;
  }

  static fromJsonString(jsonStr: string): PkdRevokedDatabase {
    const decoded = JSON.parse(jsonStr) as RevokedDbJson;
    const rawList = decoded.revoked_certs;
    const crlCount = decoded.crl_count;
    if (rawList === undefined || crlCount === undefined) {
      throw new FormatException(
        'Revocation DB missing required revoked_certs or crl_count fields'
      );
    }
    const bySerial = new Map<string, RevokedCertEntry[]>();
    for (let i = 0; i < rawList.length; i++) {
      const raw = rawList[i];
      const issuer = raw.issuer;
      const serial = raw.serial;
      if (issuer === undefined || serial === undefined || serial.trim().length === 0) {
        throw new FormatException('Malformed revoked certificate entry');
      }
      const entry = new RevokedCertEntry(
        issuer,
        WeakCertsDatabase.normalizeSerial(serial),
        raw.revocation_date ?? ''
      );
      const existing = bySerial.get(entry.serial);
      if (existing === undefined) {
        bySerial.set(entry.serial, [entry]);
      } else {
        existing.push(entry);
      }
    }
    return new PkdRevokedDatabase(bySerial, rawList.length, crlCount);
  }

  findMatch(serialHex: string, issuerDn: string): RevokedCertEntry | null {
    const normalized = WeakCertsDatabase.normalizeSerial(serialHex);
    const candidates = this.bySerial.get(normalized);
    if (candidates === undefined) {
      return null;
    }
    for (let i = 0; i < candidates.length; i++) {
      if (WeakCertsDatabase.issuersMatch(candidates[i].issuer, issuerDn)) {
        return candidates[i];
      }
    }
    return null;
  }
}
