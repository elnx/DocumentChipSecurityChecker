// Decoding MRZ character scores with check-digit guided corrections.

import { IcaoMrz, MrzField, MrzFormat, formatLineLength } from '../core/mrz';
import { OCRB_ALPHABET } from './ocrb_data';

const KINDS_TD1: string[] = [
  'LLLLLAAAAAAAAADAAAAAAAAAAAAAAA',
  'DDDDDDDSDDDDDDDLLLAAAAAAAAAAAD',
  'LLLLLLLLLLLLLLLLLLLLLLLLLLLLLL'
];

const KINDS_TD2: string[] = [
  'LLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLL',
  'AAAAAAAAADLLLDDDDDDDSDDDDDDDAAAAAAAD'
];

const KINDS_TD3: string[] = [
  'LLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLL',
  'AAAAAAAAADLLLDDDDDDDSDDDDDDDAAAAAAAAAAAAAADD'
];

class Span {
  readonly from: number;
  readonly to: number;

  constructor(from: number, to: number) {
    this.from = from;
    this.to = to;
  }
}

function buildSpans(): Map<MrzFormat, Map<MrzField, Span[]>> {
  const td1 = new Map<MrzField, Span[]>();
  td1.set(MrzField.DOCUMENT_NUMBER, [new Span(5, 30)]);
  td1.set(MrzField.BIRTH_DATE, [new Span(30, 37)]);
  td1.set(MrzField.EXPIRY_DATE, [new Span(38, 45)]);
  td1.set(MrzField.COMPOSITE, [new Span(5, 30), new Span(30, 37), new Span(38, 45), new Span(48, 60)]);

  const td2 = new Map<MrzField, Span[]>();
  td2.set(MrzField.DOCUMENT_NUMBER, [new Span(36, 46), new Span(64, 71)]);
  td2.set(MrzField.BIRTH_DATE, [new Span(49, 56)]);
  td2.set(MrzField.EXPIRY_DATE, [new Span(57, 64)]);
  td2.set(MrzField.COMPOSITE, [new Span(36, 46), new Span(49, 56), new Span(57, 72)]);

  const td3 = new Map<MrzField, Span[]>();
  td3.set(MrzField.DOCUMENT_NUMBER, [new Span(44, 54)]);
  td3.set(MrzField.BIRTH_DATE, [new Span(57, 64)]);
  td3.set(MrzField.EXPIRY_DATE, [new Span(65, 72)]);
  td3.set(MrzField.PERSONAL_NUMBER, [new Span(72, 87)]);
  td3.set(MrzField.COMPOSITE, [new Span(44, 54), new Span(57, 64), new Span(65, 88)]);

  const map = new Map<MrzFormat, Map<MrzField, Span[]>>();
  map.set(MrzFormat.TD1, td1);
  map.set(MrzFormat.TD2, td2);
  map.set(MrzFormat.TD3, td3);
  return map;
}

const SPANS = buildSpans();
const MAX_COST = 5;
const MAX_REPLACEMENTS = 3;

export class Decoded {
  readonly text: string;
  readonly mrz: IcaoMrz | null;
  readonly replaced: number[];
  readonly cost: number;
  readonly margin: number;

  constructor(
    text: string,
    mrz: IcaoMrz | null,
    replaced: number[],
    cost: number,
    margin: number
  ) {
    this.text = text;
    this.mrz = mrz;
    this.replaced = replaced;
    this.cost = cost;
    this.margin = margin;
  }

  get isValid(): boolean {
    return this.mrz !== null && this.mrz.isValid &&
      this.mrz.birthDate !== null && this.mrz.expiryDate !== null;
  }
}

class Ranked {
  readonly c: number;
  readonly s: number;

  constructor(c: number, s: number) {
    this.c = c;
    this.s = s;
  }
}

class Option {
  readonly c: number;
  readonly cost: number;

  constructor(c: number, cost: number) {
    this.c = c;
    this.cost = cost;
  }
}

class Candidate {
  readonly i: number;
  readonly c: number;
  readonly cost: number;

  constructor(i: number, c: number, cost: number) {
    this.i = i;
    this.c = c;
    this.cost = cost;
  }
}

class Combo {
  readonly cost: number;
  readonly picked: Candidate[];

  constructor(cost: number, picked: Candidate[]) {
    this.cost = cost;
    this.picked = picked;
  }
}

const FILLER_INDICES: number[] = [OCRB_ALPHABET.indexOf('<')];
const DIGIT_INDICES: number[] = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, OCRB_ALPHABET.indexOf('<')];
const LETTER_INDICES: number[] = [OCRB_ALPHABET.indexOf('<')];
for (let i = 0; i < 26; i++) {
  LETTER_INDICES.push(OCRB_ALPHABET.indexOf(String.fromCharCode(65 + i)));
}
const ANY_INDICES: number[] = [];
for (let i = 0; i < OCRB_ALPHABET.length; i++) {
  ANY_INDICES.push(i);
}
const SEX_INDICES: number[] = [];
const SEX_CHARS = 'MFX<';
for (let i = 0; i < SEX_CHARS.length; i++) {
  SEX_INDICES.push(OCRB_ALPHABET.indexOf(SEX_CHARS.charAt(i)));
}

function allowed(kind: string): number[] {
  if (kind === 'D') {
    return DIGIT_INDICES;
  }
  if (kind === 'L') {
    return LETTER_INDICES;
  }
  if (kind === 'S') {
    return SEX_INDICES;
  }
  return ANY_INDICES;
}

function kindsFor(format: MrzFormat): string {
  let lines: string[];
  if (format === MrzFormat.TD1) {
    lines = KINDS_TD1;
  } else if (format === MrzFormat.TD2) {
    lines = KINDS_TD2;
  } else {
    lines = KINDS_TD3;
  }
  let joined = '';
  for (let i = 0; i < lines.length; i++) {
    joined += lines[i];
  }
  return joined;
}

function spanOf(format: MrzFormat, field: MrzField): number[] {
  const out: number[] = [];
  const formatSpans = SPANS.get(format);
  if (formatSpans === undefined) {
    return out;
  }
  const spans = formatSpans.get(field);
  if (spans === undefined) {
    return out;
  }
  for (let i = 0; i < spans.length; i++) {
    for (let k = spans[i].from; k < spans[i].to; k++) {
      out.push(k);
    }
  }
  return out;
}

function collectCombos(
  pool: Candidate[],
  from: number,
  picked: Candidate[],
  cost: number,
  combos: Combo[]
): void {
  if (picked.length > 0) {
    combos.push(new Combo(cost, picked.slice()));
  }
  if (picked.length === MAX_REPLACEMENTS) {
    return;
  }
  for (let k = from; k < pool.length; k++) {
    const candidate = pool[k];
    let duplicate = false;
    for (let p = 0; p < picked.length; p++) {
      if (picked[p].i === candidate.i) {
        duplicate = true;
        break;
      }
    }
    if (duplicate) {
      continue;
    }
    if (picked.length === 2 && k >= 16) {
      break;
    }
    picked.push(candidate);
    collectCombos(pool, k + 1, picked, cost + candidate.cost, combos);
    picked.pop();
  }
}

export function decode(format: MrzFormat, scores: Float32Array[]): Decoded {
  const kinds = kindsFor(format);
  const width = formatLineLength(format);
  const chars: number[] = new Array<number>(scores.length).fill(0);
  const options: Option[][] = [];
  let margin = Number.POSITIVE_INFINITY;
  for (let i = 0; i < scores.length; i++) {
    const allow = allowed(kinds.charAt(i));
    const ranked: Ranked[] = [];
    for (let k = 0; k < allow.length; k++) {
      const c = allow[k];
      ranked.push(new Ranked(c, scores[i][c]));
    }
    ranked.sort((a: Ranked, b: Ranked): number => b.s - a.s);
    chars[i] = ranked[0].c;
    if (ranked.length > 1) {
      const lead = ranked[0].s - ranked[1].s;
      if (lead < margin) {
        margin = lead;
      }
    }
    const opts: Option[] = [];
    for (let k = 1; k < ranked.length; k++) {
      const cost = ranked[0].s - ranked[k].s;
      if (cost <= MAX_COST) {
        opts.push(new Option(ranked[k].c, cost));
      }
    }
    options.push(opts);
  }

  const text = (values: number[]): string => {
    let out = '';
    for (let i = 0; i < values.length; i++) {
      if (i > 0 && i % width === 0) {
        out += '\n';
      }
      out += OCRB_ALPHABET.charAt(values[i]);
    }
    return out;
  };

  const parse = (value: string): IcaoMrz | null => {
    try {
      return IcaoMrz.parse(value);
    } catch (e) {
      return null;
    }
  };

  const first = text(chars);
  const firstMrz = parse(first);
  const read = new Decoded(first, firstMrz, [], 0, margin);
  if (firstMrz === null || read.isValid) {
    return read;
  }

  const positions = new Set<number>();
  const invalidFields = Array.from(firstMrz.invalidFields);
  for (let i = 0; i < invalidFields.length; i++) {
    const indices = spanOf(format, invalidFields[i]);
    for (let k = 0; k < indices.length; k++) {
      positions.add(indices[k]);
    }
  }
  if (firstMrz.birthDate === null) {
    const indices = spanOf(format, MrzField.BIRTH_DATE);
    for (let k = 0; k < indices.length; k++) {
      positions.add(indices[k]);
    }
  }
  if (firstMrz.expiryDate === null) {
    const indices = spanOf(format, MrzField.EXPIRY_DATE);
    for (let k = 0; k < indices.length; k++) {
      positions.add(indices[k]);
    }
  }

  const candidates: Candidate[] = [];
  const positionList = Array.from(positions);
  for (let p = 0; p < positionList.length; p++) {
    const i = positionList[p];
    const opts = options[i];
    for (let k = 0; k < opts.length; k++) {
      candidates.push(new Candidate(i, opts[k].c, opts[k].cost));
    }
  }
  candidates.sort((a: Candidate, b: Candidate): number => a.cost - b.cost);
  const pool = candidates.slice(0, 24);

  const combos: Combo[] = [];
  collectCombos(pool, 0, [], 0, combos);
  combos.sort((a: Combo, b: Combo): number => a.cost - b.cost);

  for (let c = 0; c < combos.length; c++) {
    const combo = combos[c];
    const fixed = chars.slice();
    for (let p = 0; p < combo.picked.length; p++) {
      fixed[combo.picked[p].i] = combo.picked[p].c;
    }
    const candidateText = text(fixed);
    const mrz = parse(candidateText);
    const replaced: number[] = [];
    for (let p = 0; p < combo.picked.length; p++) {
      replaced.push(combo.picked[p].i);
    }
    replaced.sort((a: number, b: number): number => a - b);
    const decoded = new Decoded(candidateText, mrz, replaced, combo.cost, margin);
    if (decoded.isValid) {
      return decoded;
    }
  }
  return read;
}
