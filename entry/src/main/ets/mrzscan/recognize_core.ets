// Unified MRZ recognition: one blob scan per orientation shared by the
// ICAO multi-line recognizer and the 1-line Chinese card recognizer.

import { IcaoMrz } from '../core/mrz';
import { ChineseCardMrzFields } from '../core/chinese_card_mrz';
import { GreyPlane } from './plane';
import { findBlobs } from './blobs';
import { CellGeometry, MrzLayout, TextLine, findLines, findLayout } from './layout';
import { sampleCell } from './glyphs';
import { classify } from './classifier';
import { decode, Decoded } from './decoder';
import { ChineseCardMrzRecognizer } from './chinese_card_recognizer';

class DetectedPlane {
  readonly layout: MrzLayout | null;
  readonly lines: TextLine[];
  readonly factor: number;

  constructor(layout: MrzLayout | null, lines: TextLine[], factor: number) {
    this.layout = layout;
    this.lines = lines;
    this.factor = factor;
  }
}

function detectPlane(plane: GreyPlane, deadline: number): DetectedPlane {
  const longest = Math.max(plane.width, plane.height);
  const factor = Math.ceil(longest / 1400);
  const small = plane.shrink(factor);
  const shortest = Math.min(small.width, small.height);
  let window = Math.max(15, Math.floor(shortest / 5)) | 1;
  for (let pass = 0; pass < 2; pass++) {
    if (deadline > 0 && Date.now() > deadline) {
      return new DetectedPlane(null, [], factor);
    }
    const blobs = findBlobs(
      small, window, 7, Math.max(8, Math.floor(shortest / 3)),
      12, 10, deadline
    );
    const lines = findLines(blobs);
    const layout = findLayout(lines);
    if (layout !== null) {
      return new DetectedPlane(layout.scaled(factor), lines, factor);
    }
    if (lines.length === 0) {
      return new DetectedPlane(null, [], factor);
    }
    const heights: number[] = [];
    for (let i = 0; i < lines.length; i++) {
      heights.push(lines[i].charHeight);
    }
    heights.sort((a: number, b: number): number => a - b);
    const fitted = Math.max(15, Math.round(heights[heights.length - 1] * 3)) | 1;
    if (fitted >= window) {
      return new DetectedPlane(null, lines, factor);
    }
    window = fitted;
  }
  return new DetectedPlane(null, [], factor);
}

class RecognizedFields {
  readonly documentNumber: string;
  readonly birthDate: string;
  readonly expiryDate: string;

  constructor(documentNumber: string, birthDate: string, expiryDate: string) {
    this.documentNumber = documentNumber;
    this.birthDate = birthDate;
    this.expiryDate = expiryDate;
  }
}

function two(v: number): string {
  return v < 10 ? '0' + v.toString() : v.toString();
}

function formatYyMmDd(year: number, month: number, day: number): string {
  return two(year % 100) + two(month) + two(day);
}

function recognizePlane(
  plane: GreyPlane,
  deadline: number,
  cnRecognizer: ChineseCardMrzRecognizer
): RecognizedFields | null {
  const detected = detectPlane(plane, deadline);
  if (detected.layout !== null) {
    const layout = detected.layout;
    const scores: Float32Array[] = [];
    for (let i = 0; i < layout.cells.length; i++) {
      const line = layout.cells[i];
      for (let j = 0; j < line.length; j++) {
        scores.push(classify(sampleCell(plane, line[j])));
      }
    }
    const decoded: Decoded = decode(layout.format, scores);
    if (decoded.isValid && decoded.mrz !== null) {
      const mrz: IcaoMrz = decoded.mrz;
      const dob = mrz.birthDate;
      const doe = mrz.expiryDate;
      if (dob !== null && dob.month !== null && dob.day !== null && doe !== null) {
        return new RecognizedFields(
          mrz.documentNumber.replace(/</g, ''),
          formatYyMmDd(dob.year, dob.month, dob.day),
          formatYyMmDd(doe.getUTCFullYear(), doe.getUTCMonth() + 1, doe.getUTCDate())
        );
      }
    }
  }

  // Try the 1-line 30-character Chinese card MRZ using the same detected lines.
  const lines = detected.lines;
  const candidates: TextLine[] = [];
  for (let i = 0; i < lines.length; i++) {
    if (lines[i].count >= 25 && lines[i].count <= 34) {
      candidates.push(lines[i]);
    }
  }
  candidates.sort((a: TextLine, b: TextLine): number =>
    Math.abs(a.count - 30) - Math.abs(b.count - 30));
  const take = Math.min(4, candidates.length);
  for (let i = 0; i < take; i++) {
    if (deadline > 0 && Date.now() > deadline) {
      break;
    }
    const cn: ChineseCardMrzFields | null =
      cnRecognizer.decodeLine(plane, candidates[i], detected.factor);
    if (cn !== null) {
      return new RecognizedFields(cn.passportNumber, cn.dateOfBirth, cn.dateOfExpiry);
    }
  }
  return null;
}

function rotateQuarter(
  grey: Uint8Array,
  width: number,
  height: number,
  clockwise: boolean
): Uint8Array {
  const out = new Uint8Array(grey.length);
  if (clockwise) {
    for (let y = 0; y < height; y++) {
      const row = y * width;
      const destX = height - 1 - y;
      for (let x = 0; x < width; x++) {
        out[x * height + destX] = grey[row + x];
      }
    }
  } else {
    for (let y = 0; y < height; y++) {
      const row = y * width;
      for (let x = 0; x < width; x++) {
        out[(width - 1 - x) * height + y] = grey[row + x];
      }
    }
  }
  return out;
}

function formatResult(result: RecognizedFields | null): string {
  if (result === null) {
    return '';
  }
  return result.documentNumber + '|' + result.birthDate + '|' + result.expiryDate;
}

export function recognizeGreyPixels(
  grey: Uint8Array,
  width: number,
  height: number
): string {
  const deadline = Date.now() + 4000;
  const cnRecognizer = new ChineseCardMrzRecognizer();

  const upright = new GreyPlane(width, height, grey);
  const result = formatResult(recognizePlane(upright, deadline, cnRecognizer));
  if (result.length > 0) {
    return result;
  }

  if (Date.now() < deadline) {
    const turned = new Uint8Array(grey.length);
    for (let i = 0, j = grey.length - 1; j >= 0; i++, j--) {
      turned[i] = grey[j];
    }
    const flipped = new GreyPlane(width, height, turned);
    const flippedResult = formatResult(recognizePlane(flipped, deadline, cnRecognizer));
    if (flippedResult.length > 0) {
      return flippedResult;
    }
  }

  if (Date.now() < deadline) {
    const clockwise = new GreyPlane(
      height, width, rotateQuarter(grey, width, height, true)
    );
    const clockwiseResult = formatResult(recognizePlane(clockwise, deadline, cnRecognizer));
    if (clockwiseResult.length > 0) {
      return clockwiseResult;
    }
  }

  if (Date.now() < deadline) {
    const counterClockwise = new GreyPlane(
      height, width, rotateQuarter(grey, width, height, false)
    );
    const counterClockwiseResult =
      formatResult(recognizePlane(counterClockwise, deadline, cnRecognizer));
    if (counterClockwiseResult.length > 0) {
      return counterClockwiseResult;
    }
  }
  return '';
}
