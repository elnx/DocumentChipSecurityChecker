// Offline OCR-B MRZ recognition from an in-memory JPEG buffer.

import { image } from '@kit.ImageKit';
import { taskpool } from '@kit.ArkTS';
import { hilog } from '@kit.PerformanceAnalysisKit';
import { recognizeGreyConcurrent } from '../mrzscan/recognize_task';
import { recognizeJpegWithCoreVision } from './mrz_core_vision';

export class ScannedMrzFields {
  readonly passportNumber: string;
  readonly dateOfBirth: string;
  readonly dateOfExpiry: string;

  constructor(passportNumber: string, dateOfBirth: string, dateOfExpiry: string) {
    this.passportNumber = passportNumber;
    this.dateOfBirth = dateOfBirth;
    this.dateOfExpiry = dateOfExpiry;
  }
}

async function recognizeSource(
  source: image.ImageSource
): Promise<ScannedMrzFields | null> {
  let pixelMap: image.PixelMap | null = null;
  try {
    const info = source.getImageInfoSync();
    let width = info.size.width;
    let height = info.size.height;
    const maxDim = 1200;
    const longest = Math.max(width, height);
    if (longest > maxDim) {
      const scale = maxDim / longest;
      width = Math.max(1, Math.round(width * scale));
      height = Math.max(1, Math.round(height * scale));
    }
    const options: image.DecodingOptions = {
      desiredSize: { width: width, height: height },
      desiredPixelFormat: image.PixelMapFormat.RGBA_8888,
      editable: false
    };
    pixelMap = await source.createPixelMap(options);
    const pixelInfo = pixelMap.getImageInfoSync();
    const pw = pixelInfo.size.width;
    const ph = pixelInfo.size.height;
    const buffer = new ArrayBuffer(pw * ph * 4);
    await pixelMap.readPixelsToBuffer(buffer);
    const rgba = new Uint8Array(buffer);
    const grey = new Uint8Array(pw * ph);
    for (let i = 0, j = 0; j < grey.length; i += 4, j++) {
      grey[j] = (rgba[i] * 77 + rgba[i + 1] * 150 + rgba[i + 2] * 29) >> 8;
    }
    const task = new taskpool.Task(recognizeGreyConcurrent, grey.buffer as ArrayBuffer, pw, ph);
    const result = await taskpool.execute(task) as string;
    if (result.length === 0) {
      return null;
    }
    const parts = result.split('|');
    if (parts.length < 3) {
      return null;
    }
    return new ScannedMrzFields(parts[0], parts[1], parts[2]);
  } finally {
    if (pixelMap !== null) {
      try {
        await pixelMap.release();
      } catch (e) {
        // Best effort.
      }
    }
    try {
      await source.release();
    } catch (e) {
      // Best effort.
    }
  }
}

function parseFields(result: string): ScannedMrzFields | null {
  if (result.length === 0) {
    return null;
  }
  const parts = result.split('|');
  if (parts.length < 3) {
    return null;
  }
  return new ScannedMrzFields(parts[0], parts[1], parts[2]);
}

export async function recognizeJpegBuffer(
  jpeg: ArrayBuffer
): Promise<ScannedMrzFields | null> {
  try {
    const visionResult = await recognizeJpegWithCoreVision(jpeg);
    const fields = parseFields(visionResult);
    if (fields !== null) {
      return fields;
    }
  } catch (e) {
    // Fall back to the custom OCR-B pipeline below.
  }
  hilog.info(0x0000, 'PassportChecker', 'CoreVision OCR no MRZ, using custom OCR');
  const source = image.createImageSource(jpeg);
  return await recognizeSource(source);
}
