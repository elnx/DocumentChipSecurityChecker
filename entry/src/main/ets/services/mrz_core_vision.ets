// Core Vision Kit OCR path for MRZ recognition.
// The original custom OCR-B pipeline remains in mrzscan/ and is used as fallback.

import { textRecognition } from '@kit.CoreVisionKit';
import { image } from '@kit.ImageKit';
import { hilog } from '@kit.PerformanceAnalysisKit';
import { IcaoMrz } from '../core/mrz';
import { ChineseCardMrzFields, ChineseCardMrzParser } from '../core/chinese_card_mrz';

const DOMAIN = 0x0000;
const TAG = 'PassportChecker';

let ocrReady: boolean = false;
let ocrInitFailed: boolean = false;

const TD1_MASKS: string[] = [
  'LLLLLAAAAAAAAADAAAAAAAAAAAAAAA',
  'DDDDDDDSDDDDDDDLLLAAAAAAAAAAAD',
  'LLLLLLLLLLLLLLLLLLLLLLLLLLLLLL'
];
const TD2_MASKS: string[] = [
  'LLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLL',
  'AAAAAAAAADLLLDDDDDDDSDDDDDDDAAAAAAAD'
];
const TD3_MASKS: string[] = [
  'LLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLL',
  'AAAAAAAAADLLLDDDDDDDSDDDDDDDAAAAAAAAAAAAAADD'
];
const CARD_MASK: string = 'LLAAAAAAAAAD<DDDDDDD<DDDDDDD<D';

async function ensureOcrReady(): Promise<boolean> {
  if (ocrReady) {
    return true;
  }
  if (ocrInitFailed) {
    return false;
  }
  try {
    const ok = await textRecognition.init();
    if (ok) {
      ocrReady = true;
      return true;
    }
  } catch (e) {
    // Fall through to mark failed.
  }
  ocrInitFailed = true;
  hilog.error(DOMAIN, TAG, 'CoreVision OCR init failed');
  return false;
}

function cleanOcrLine(raw: string): string {
  let out = '';
  for (let i = 0; i < raw.length; i++) {
    let code = raw.charCodeAt(i);
    let ch = raw.charAt(i);
    if (code >= 0xFF01 && code <= 0xFF5E) {
      code -= 0xFEE0;
      ch = String.fromCharCode(code);
    }
    if ((code >= 0x30 && code <= 0x39) || (code >= 0x41 && code <= 0x5A)) {
      out += ch;
    } else if (code >= 0x61 && code <= 0x7A) {
      out += String.fromCharCode(code - 0x20);
    } else if (ch === '<' || ch === '‹' || ch === '›' ||
      ch === '〈' || ch === '〉' || ch === '《' || ch === '》') {
      out += '<';
    }
  }
  return out;
}

function digitCorrection(ch: string): string {
  if (ch >= '0' && ch <= '9') {
    return ch;
  }
  if (ch === 'O' || ch === 'Q' || ch === 'D') {
    return '0';
  }
  if (ch === 'I' || ch === 'L') {
    return '1';
  }
  if (ch === 'Z') {
    return '2';
  }
  if (ch === 'A') {
    return '4';
  }
  if (ch === 'S') {
    return '5';
  }
  if (ch === 'G') {
    return '6';
  }
  if (ch === 'T') {
    return '7';
  }
  if (ch === 'B') {
    return '8';
  }
  if (ch === '<') {
    return '0';
  }
  return ch;
}

function letterCorrection(ch: string): string {
  if ((ch >= 'A' && ch <= 'Z') || ch === '<') {
    return ch;
  }
  if (ch === '0') {
    return 'O';
  }
  if (ch === '1') {
    return 'I';
  }
  if (ch === '2') {
    return 'Z';
  }
  if (ch === '4') {
    return 'A';
  }
  if (ch === '5') {
    return 'S';
  }
  if (ch === '6') {
    return 'G';
  }
  if (ch === '7') {
    return 'T';
  }
  if (ch === '8') {
    return 'B';
  }
  return ch;
}

function correctByMask(line: string, mask: string): string {
  let out = '';
  for (let i = 0; i < mask.length; i++) {
    const ch = i < line.length ? line.charAt(i) : '<';
    const kind = mask.charAt(i);
    if (kind === 'D') {
      out += digitCorrection(ch);
    } else if (kind === 'L') {
      out += letterCorrection(ch);
    } else {
      out += ch;
    }
  }
  return out;
}

function padOrTrim(line: string, width: number): string {
  if (line.length === width) {
    return line;
  }
  if (line.length > width) {
    return line.substring(0, width);
  }
  let out = line;
  while (out.length < width) {
    out += '<';
  }
  return out;
}

function two(v: number): string {
  return v < 10 ? '0' + v.toString() : v.toString();
}

function formatYyMmDd(year: number, month: number, day: number): string {
  return two(year % 100) + two(month) + two(day);
}

function fieldsFromIcao(mrz: IcaoMrz): string {
  if (!mrz.isValid || mrz.birthDate === null || mrz.birthDate.month === null ||
    mrz.birthDate.day === null || mrz.expiryDate === null) {
    return '';
  }
  const docNo = mrz.documentNumber.replace(/</g, '');
  if (docNo.length === 0) {
    return '';
  }
  const dob = formatYyMmDd(mrz.birthDate.year, mrz.birthDate.month, mrz.birthDate.day);
  const doe = formatYyMmDd(
    mrz.expiryDate.getUTCFullYear(),
    mrz.expiryDate.getUTCMonth() + 1,
    mrz.expiryDate.getUTCDate()
  );
  return docNo + '|' + dob + '|' + doe;
}

function tryParseIcao(rawLines: string[], masks: string[]): string {
  const width = masks[0].length;
  if (rawLines.length !== masks.length) {
    return '';
  }
  const padded: string[] = [];
  const corrected: string[] = [];
  for (let i = 0; i < rawLines.length; i++) {
    const p = padOrTrim(rawLines[i], width);
    padded.push(p);
    corrected.push(correctByMask(p, masks[i]));
  }
  const attempts: string[] = [padded.join('\n'), corrected.join('\n')];
  for (let a = 0; a < attempts.length; a++) {
    try {
      const mrz = IcaoMrz.parse(attempts[a]);
      const fields = fieldsFromIcao(mrz);
      if (fields.length > 0) {
        return fields;
      }
    } catch (e) {
      // Try next candidate.
    }
  }
  return '';
}

function tryChineseCard(raw: string): string {
  const line = padOrTrim(raw, 30);
  const attempts: string[] = [line, correctByMask(line, CARD_MASK)];
  for (let i = 0; i < attempts.length; i++) {
    const parsed: ChineseCardMrzFields | null = ChineseCardMrzParser.parseLine(attempts[i]);
    if (parsed !== null) {
      return parsed.passportNumber + '|' + parsed.dateOfBirth + '|' + parsed.dateOfExpiry;
    }
  }
  return '';
}

function extractMrzFields(rawLines: string[]): string {
  const cleaned: string[] = [];
  for (let i = 0; i < rawLines.length; i++) {
    const line = cleanOcrLine(rawLines[i]);
    if (line.length >= 24 && line.length <= 50) {
      cleaned.push(line);
    }
  }
  if (cleaned.length === 0) {
    return '';
  }

  // Standard ICAO TD3 (2x44) and TD2 (2x36).
  for (let i = 0; i < cleaned.length; i++) {
    for (let j = 0; j < cleaned.length; j++) {
      if (i === j) {
        continue;
      }
      const a = cleaned[i];
      const b = cleaned[j];
      const longest = Math.max(a.length, b.length);
      const shortest = Math.min(a.length, b.length);
      if (longest >= 40 && shortest >= 30) {
        const td3 = tryParseIcao([a, b], TD3_MASKS);
        if (td3.length > 0) {
          return td3;
        }
      }
      if (longest <= 40 && shortest >= 28) {
        const td2 = tryParseIcao([a, b], TD2_MASKS);
        if (td2.length > 0) {
          return td2;
        }
      }
    }
  }

  // ICAO TD1 (3x30).
  for (let i = 0; i < cleaned.length; i++) {
    if (cleaned[i].length < 26 || cleaned[i].length > 34) {
      continue;
    }
    for (let j = 0; j < cleaned.length; j++) {
      if (j === i || cleaned[j].length < 26 || cleaned[j].length > 34) {
        continue;
      }
      for (let k = 0; k < cleaned.length; k++) {
        if (k === i || k === j || cleaned[k].length < 26 || cleaned[k].length > 34) {
          continue;
        }
        const td1 = tryParseIcao([cleaned[i], cleaned[j], cleaned[k]], TD1_MASKS);
        if (td1.length > 0) {
          return td1;
        }
      }
    }
  }

  // Chinese card-format travel permit (1x30).
  for (let i = 0; i < cleaned.length; i++) {
    if (cleaned[i].length >= 26 && cleaned[i].length <= 34) {
      const card = tryChineseCard(cleaned[i]);
      if (card.length > 0) {
        return card;
      }
    }
  }
  return '';
}

export async function recognizeJpegWithCoreVision(jpeg: ArrayBuffer): Promise<string> {
  if (!(await ensureOcrReady())) {
    return '';
  }
  let pixelMap: image.PixelMap | null = null;
  let source: image.ImageSource | null = null;
  try {
    source = image.createImageSource(jpeg);
    const info = source.getImageInfoSync();
    const options: image.DecodingOptions = {
      desiredSize: { width: info.size.width, height: info.size.height },
      desiredPixelFormat: image.PixelMapFormat.RGBA_8888,
      editable: true
    };
    pixelMap = await source.createPixelMap(options);
    const visionInfo: textRecognition.VisionInfo = { pixelMap: pixelMap };
    const config: textRecognition.TextRecognitionConfiguration = {
      isDirectionDetectionSupported: true
    };
    const result = await textRecognition.recognizeText(visionInfo, config);
    const lines: string[] = [];
    for (let i = 0; i < result.blocks.length; i++) {
      const blockLines = result.blocks[i].lines;
      for (let j = 0; j < blockLines.length; j++) {
        lines.push(blockLines[j].value);
      }
    }
    if (result.value.length > 0) {
      const valueLines = result.value.split('\n');
      for (let i = 0; i < valueLines.length; i++) {
        lines.push(valueLines[i]);
      }
    }
    const fields = extractMrzFields(lines);
    if (fields.length > 0) {
      hilog.info(DOMAIN, TAG, 'CoreVision OCR MRZ matched');
    }
    return fields;
  } catch (e) {
    let message = 'unknown';
    if (e instanceof Error) {
      message = e.message;
    }
    hilog.error(DOMAIN, TAG, 'CoreVision OCR failed: %{public}s', message);
    return '';
  } finally {
    if (pixelMap !== null) {
      try {
        await pixelMap.release();
      } catch (e) {
        // Best effort.
      }
    }
    if (source !== null) {
      try {
        await source.release();
      } catch (e) {
        // Best effort.
      }
    }
  }
}
