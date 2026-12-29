// Offline OCR-B recognizer for 1-line 30-character Chinese card MRZs.

import { ChineseCardMrzFields, ChineseCardMrzParser } from '../core/chinese_card_mrz';
import { MrzValidator } from '../core/mrz_validator';
import { GreyPlane } from './plane';
import { CellGeometry, TextLine } from './layout';
import { sampleCell } from './glyphs';
import { classify } from './classifier';
import { OCRB_ALPHABET } from './ocrb_data';

const DIGIT_INDICES: number[] = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9];
const FILLER_INDEX: number = 10;
const LETTER_INDICES: number[] = [
  11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26,
  27, 28, 29, 30, 31, 32, 33, 34, 35, 36
];
const DOC_CODE_SECOND_INDICES: number[] = [
  10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26,
  27, 28, 29, 30, 31, 32, 33, 34, 35, 36
];
const ALL_INDICES: number[] = [];
for (let i = 0; i < OCRB_ALPHABET.length; i++) {
  ALL_INDICES.push(i);
}
const LAST_CHAR_INDICES: number[] = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10];

class StringPair {
  readonly data: string;
  readonly cd: string;

  constructor(data: string, cd: string) {
    this.data = data;
    this.cd = cd;
  }
}

export class ChineseCardMrzRecognizer {
  decodeLine(
    plane: GreyPlane,
    line: TextLine,
    scale: number
  ): ChineseCardMrzFields | null {
    const angle = Math.atan(line.slope);
    const cosA = Math.cos(angle);
    const pitch = line.pitch;
    const shifts: number[] = [0, -1, 1];
    for (let s = 0; s < shifts.length; s++) {
      const shift = shifts[s];
      const scores: Float32Array[] = [];
      let outOfBounds = false;
      for (let i = 0; i < 30; i++) {
        const xSmall = line.startX + (i + shift) * pitch * cosA;
        const ySmall = line.baselineAt(xSmall);
        const x = xSmall * scale;
        const y = ySmall * scale;
        if (x < 0 || x >= plane.width || y < 0 || y >= plane.height) {
          outOfBounds = true;
          break;
        }
        const cell = new CellGeometry(
          x, y, pitch * scale, line.charHeight * scale, angle
        );
        scores.push(classify(sampleCell(plane, cell)));
      }
      if (outOfBounds || scores.length !== 30) {
        continue;
      }
      const decoded = this.decodeScores(scores);
      if (decoded !== null) {
        return decoded;
      }
    }
    return null;
  }

  private decodeScores(scores: Float32Array[]): ChineseCardMrzFields | null {
    const separators: number[] = [12, 20, 28];
    for (let i = 0; i < separators.length; i++) {
      if (scores[separators[i]][FILLER_INDEX] < -6.0) {
        return null;
      }
    }
    const c0 = this.bestChar(scores[0], LETTER_INDICES);
    const c1 = this.bestChar(scores[1], DOC_CODE_SECOND_INDICES);

    const docNoField = this.decodeFieldWithCheckDigit(
      scores.slice(2, 11), scores[11], ALL_INDICES
    );
    if (docNoField === null) {
      return null;
    }
    const doeField = this.decodeFieldWithCheckDigit(
      scores.slice(13, 19), scores[19], DIGIT_INDICES
    );
    if (doeField === null) {
      return null;
    }
    const dobField = this.decodeFieldWithCheckDigit(
      scores.slice(21, 27), scores[27], DIGIT_INDICES
    );
    if (dobField === null) {
      return null;
    }
    const lastChar = this.bestChar(scores[29], LAST_CHAR_INDICES);
    const candidateLine = c0 + c1 + docNoField.data + docNoField.cd + '<' +
      doeField.data + doeField.cd + '<' + dobField.data + dobField.cd + '<' +
      lastChar;
    return ChineseCardMrzParser.parseLine(candidateLine);
  }

  private bestChar(score: Float32Array, allowed: number[]): string {
    let bestIdx = allowed[0];
    let bestScore = score[bestIdx];
    for (let i = 0; i < allowed.length; i++) {
      const idx = allowed[i];
      if (score[idx] > bestScore) {
        bestScore = score[idx];
        bestIdx = idx;
      }
    }
    return OCRB_ALPHABET.charAt(bestIdx);
  }

  private decodeFieldWithCheckDigit(
    dataScores: Float32Array[],
    cdScore: Float32Array,
    allowedData: number[]
  ): StringPair | null {
    const dataChars: string[] = [];
    for (let i = 0; i < dataScores.length; i++) {
      dataChars.push(this.bestChar(dataScores[i], allowedData));
    }
    const cdChar = this.bestChar(cdScore, DIGIT_INDICES);
    const initial = dataChars.join('');
    const targetCd = parseInt(cdChar, 10);
    if (MrzValidator.computeCheckDigit(initial) === targetCd) {
      return new StringPair(initial, cdChar);
    }

    let bestData: string | null = null;
    let bestCd: string | null = null;
    let bestLoss = Number.POSITIVE_INFINITY;

    const expectedCd = MrzValidator.computeCheckDigit(initial);
    const cdTop = cdScore[targetCd];
    const cdAlt = cdScore[expectedCd];
    if (cdTop - cdAlt < 4.0) {
      bestLoss = cdTop - cdAlt;
      bestData = initial;
      bestCd = expectedCd.toString();
    }

    for (let pos = 0; pos < dataScores.length; pos++) {
      const s = dataScores[pos];
      const topChar = dataChars[pos];
      const topScore = s[OCRB_ALPHABET.indexOf(topChar)];
      const ranked = allowedData.slice();
      ranked.sort((a: number, b: number): number => s[b] - s[a]);
      const take = Math.min(3, ranked.length);
      for (let k = 0; k < take; k++) {
        const altIdx = ranked[k];
        const altChar = OCRB_ALPHABET.charAt(altIdx);
        if (altChar === topChar) {
          continue;
        }
        const loss = topScore - s[altIdx];
        if (loss >= bestLoss || loss > 4.0) {
          continue;
        }
        const trial = dataChars.slice();
        trial[pos] = altChar;
        const trialStr = trial.join('');
        if (MrzValidator.computeCheckDigit(trialStr) === targetCd) {
          bestLoss = loss;
          bestData = trialStr;
          bestCd = cdChar;
        }
      }
    }

    if (bestData !== null && bestCd !== null) {
      return new StringPair(bestData, bestCd);
    }
    return null;
  }
}
