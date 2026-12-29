// Small MLP classifier over sampled MRZ cells.

import { base64Decode } from '../core/bytes';
import { CELL_SIZE, CellSample } from './glyphs';
import { OCRB_ALPHABET } from './ocrb_data';
import {
  MODEL_B1_B64,
  MODEL_B2_B64,
  MODEL_CORRELATION_SCALE,
  MODEL_HIDDEN,
  MODEL_W1_SCALES_B64,
  MODEL_W1_WEIGHTS_B64,
  MODEL_W2_SCALES_B64,
  MODEL_W2_WEIGHTS_B64
} from './glyph_model_data';

function decodeSigned(b64: string): Int8Array {
  const raw = base64Decode(b64);
  const out = new Int8Array(raw.length);
  for (let i = 0; i < raw.length; i++) {
    out[i] = raw[i] < 128 ? raw[i] : raw[i] - 256;
  }
  return out;
}

function decodeFloats(b64: string): Float32Array {
  const raw = base64Decode(b64);
  const buffer = new ArrayBuffer(raw.length);
  new Uint8Array(buffer).set(raw);
  const view = new DataView(buffer);
  const count = Math.floor(raw.length / 4);
  const out = new Float32Array(count);
  for (let i = 0; i < count; i++) {
    out[i] = view.getFloat32(i * 4, true);
  }
  return out;
}

class GlyphModel {
  readonly w1Weights: Int8Array;
  readonly w1Scales: Float32Array;
  readonly w2Weights: Int8Array;
  readonly w2Scales: Float32Array;
  readonly b1: Float32Array;
  readonly b2: Float32Array;

  constructor() {
    this.w1Weights = decodeSigned(MODEL_W1_WEIGHTS_B64);
    this.w1Scales = decodeFloats(MODEL_W1_SCALES_B64);
    this.w2Weights = decodeSigned(MODEL_W2_WEIGHTS_B64);
    this.w2Scales = decodeFloats(MODEL_W2_SCALES_B64);
    this.b1 = decodeFloats(MODEL_B1_B64);
    this.b2 = decodeFloats(MODEL_B2_B64);
  }
}

let cachedModel: GlyphModel | null = null;

function model(): GlyphModel {
  if (cachedModel === null) {
    cachedModel = new GlyphModel();
  }
  return cachedModel;
}

export function classify(sample: CellSample): Float32Array {
  const m = model();
  const count = OCRB_ALPHABET.length;
  const inputs = CELL_SIZE + count;
  const x = new Float32Array(inputs);
  x.set(sample.window, 0);
  for (let i = 0; i < count; i++) {
    x[CELL_SIZE + i] = sample.correlations[i] * MODEL_CORRELATION_SCALE;
  }
  const hidden = new Float32Array(MODEL_HIDDEN);
  for (let j = 0; j < MODEL_HIDDEN; j++) {
    let dot = 0;
    const base = j * inputs;
    for (let i = 0; i < inputs; i++) {
      dot += m.w1Weights[base + i] * x[i];
    }
    const value = dot * m.w1Scales[j] + m.b1[j];
    hidden[j] = value > 0 ? value : 0;
  }
  const logits = new Float32Array(count);
  let top = Number.NEGATIVE_INFINITY;
  for (let k = 0; k < count; k++) {
    let dot = 0;
    const base = k * MODEL_HIDDEN;
    for (let j = 0; j < MODEL_HIDDEN; j++) {
      dot += m.w2Weights[base + j] * hidden[j];
    }
    const value = dot * m.w2Scales[k] + m.b2[k];
    logits[k] = value;
    if (value > top) {
      top = value;
    }
  }
  let total = 0;
  for (let k = 0; k < count; k++) {
    total += Math.exp(logits[k] - top);
  }
  const log = top + Math.log(total);
  for (let k = 0; k < count; k++) {
    logits[k] -= log;
  }
  return logits;
}
