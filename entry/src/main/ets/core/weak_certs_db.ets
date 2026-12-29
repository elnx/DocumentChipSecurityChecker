// Offline database of known weak Document Signer certificates and shared primes.

export class KnownWeakCertEntry {
  readonly fingerprint: string;
  readonly serial: string;
  readonly category: string;
  readonly subject: string;
  readonly issuer: string;

  constructor(
    fingerprint: string,
    serial: string,
    category: string,
    subject: string,
    issuer: string
  ) {
    this.fingerprint = fingerprint;
    this.serial = serial;
    this.category = category;
    this.subject = subject;
    this.issuer = issuer;
  }
}

interface KnownWeakCertJson {
  fingerprint?: string;
  serial?: string;
  category?: string;
  subject?: string;
  issuer?: string;
}

interface WeakCertsJson {
  generated_at?: string;
  affected_fingerprints?: string[];
  affected_serials?: string[];
  weak_primes?: string[];
  affected_certs?: KnownWeakCertJson[];
}

export class WeakCertsDatabase {
  readonly affectedFingerprints: Set<string>;
  readonly affectedSerials: Set<string>;
  readonly weakPrimes: bigint[];
  readonly byFingerprint: Map<string, KnownWeakCertEntry>;
  readonly bySerial: Map<string, KnownWeakCertEntry[]>;
  readonly generatedAt: string | null;

  constructor(
    affectedFingerprints: Set<string>,
    affectedSerials: Set<string>,
    weakPrimes: bigint[],
    byFingerprint: Map<string, KnownWeakCertEntry>,
    bySerial: Map<string, KnownWeakCertEntry[]>,
    generatedAt: string | null
  ) {
    this.affectedFingerprints = affectedFingerprints;
    this.affectedSerials = affectedSerials;
    this.weakPrimes = weakPrimes;
    this.byFingerprint = byFingerprint;
    this.bySerial = bySerial;
    this.generatedAt = generatedAt;
  }

  static fromJsonString(jsonStr: string): WeakCertsDatabase {
    const map = JSON.parse(jsonStr) as WeakCertsJson;
    const fps = new Set<string>();
    const rawFps = map.affected_fingerprints ?? [];
    for (let i = 0; i < rawFps.length; i++) {
      fps.add(rawFps[i].replace(/:/g, '').toUpperCase());
    }
    const serials = new Set<string>();
    const rawSerials = map.affected_serials ?? [];
    for (let i = 0; i < rawSerials.length; i++) {
      serials.add(WeakCertsDatabase.normalizeSerial(rawSerials[i]));
    }
    const primes: bigint[] = [];
    const rawPrimes = map.weak_primes ?? [];
    for (let i = 0; i < rawPrimes.length; i++) {
      primes.push(BigInt('0x' + rawPrimes[i]));
    }

    const byFp = new Map<string, KnownWeakCertEntry>();
    const bySer = new Map<string, KnownWeakCertEntry[]>();
    const rawEntries = map.affected_certs ?? [];
    for (let i = 0; i < rawEntries.length; i++) {
      const raw = rawEntries[i];
      const entry = new KnownWeakCertEntry(
        (raw.fingerprint ?? '').toUpperCase(),
        (raw.serial ?? '').toUpperCase(),
        raw.category ?? 'unknown',
        raw.subject ?? '',
        raw.issuer ?? ''
      );
      byFp.set(entry.fingerprint, entry);
      const normalized = WeakCertsDatabase.normalizeSerial(entry.serial);
      const existing = bySer.get(normalized);
      if (existing === undefined) {
        bySer.set(normalized, [entry]);
      } else {
        existing.push(entry);
      }
    }

    return new WeakCertsDatabase(
      fps, serials, primes, byFp, bySer, map.generated_at ?? null
    );
  }

  static normalizeSerial(s: string): string {
    let stripped = s.replace(/:/g, '').toUpperCase();
    let start = 0;
    while (start < stripped.length && stripped.charAt(start) === '0') {
      start++;
    }
    stripped = stripped.substring(start);
    return stripped.length === 0 ? '0' : stripped;
  }

  static normalizeDnTokens(dn: string): Set<string> {
    const tokens = new Set<string>();
    const parts = dn.split(',');
    for (let i = 0; i < parts.length; i++) {
      const part = parts[i].trim().toLowerCase();
      if (part.length > 0) {
        tokens.add(part);
      }
    }
    return tokens;
  }

  static issuersMatch(a: string, b: string): boolean {
    const ta = WeakCertsDatabase.normalizeDnTokens(a);
    const tb = WeakCertsDatabase.normalizeDnTokens(b);
    if (ta.size === 0 || tb.size === 0) {
      return false;
    }
    if (ta.size !== tb.size) {
      return false;
    }
    let all = true;
    tb.forEach((token: string) => {
      if (!ta.has(token)) {
        all = false;
      }
    });
    return all;
  }
}
