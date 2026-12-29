// Sampling an MRZ character cell and correlating it with OCR-B templates.

import { base64Decode } from '../core/bytes';
import { GreyPlane } from './plane';
import { CellGeometry } from './layout';
import {
  CELL_ABOVE,
  CELL_BELOW,
  OCRB_TEMPLATES_B64,
  TEMPLATE_HEIGHT,
  TEMPLATE_WIDTH
} from './ocrb_data';

export const CELL_SIZE: number = TEMPLATE_WIDTH * TEMPLATE_HEIGHT;

let normalizedTemplates: Float32Array | null = null;

function templates(): Float32Array {
  if (normalizedTemplates === null) {
    const count = OCRB_TEMPLATES_B64.length;
    const out = new Float32Array(count * CELL_SIZE);
    for (let t = 0; t < count; t++) {
      const raw = base64Decode(OCRB_TEMPLATES_B64[t]);
      let mean = 0;
      for (let i = 0; i < CELL_SIZE; i++) {
        const signed = raw[i] < 128 ? raw[i] : raw[i] - 256;
        mean += signed;
      }
      mean /= CELL_SIZE;
      let norm = 0;
      for (let i = 0; i < CELL_SIZE; i++) {
        const signed = raw[i] < 128 ? raw[i] : raw[i] - 256;
        const d = signed - mean;
        norm += d * d;
      }
      norm = Math.sqrt(norm);
      for (let i = 0; i < CELL_SIZE; i++) {
        const signed = raw[i] < 128 ? raw[i] : raw[i] - 256;
        out[t * CELL_SIZE + i] = (signed - mean) / norm;
      }
    }
    normalizedTemplates = out;
  }
  return normalizedTemplates;
}

export class CellSample {
  readonly window: Float32Array;
  readonly correlations: Float32Array;

  constructor(window: Float32Array, correlations: Float32Array) {
    this.window = window;
    this.correlations = correlations;
  }
}

const SLACK: number = 1;

export function sampleCell(plane: GreyPlane, cell: CellGeometry): CellSample {
  const cols = TEMPLATE_WIDTH + 2 * SLACK;
  const rows = TEMPLATE_HEIGHT + 2 * SLACK;
  const ux = Math.cos(cell.angle);
  const uy = Math.sin(cell.angle);
  const stepX = cell.pitch / TEMPLATE_WIDTH;
  const stepY = cell.height * (CELL_ABOVE + CELL_BELOW) / TEMPLATE_HEIGHT;
  const grid = new Float32Array(cols * rows);
  for (let row = 0; row < rows; row++) {
    const ly = -CELL_ABOVE * cell.height + (row - SLACK + 0.5) * stepY;
    for (let col = 0; col < cols; col++) {
      const lx = (col - SLACK + 0.5 - TEMPLATE_WIDTH / 2) * stepX;
      const px = cell.x + lx * ux - ly * uy;
      const py = cell.y + lx * uy + ly * ux;
      grid[row * cols + col] = -plane.boxMean(px, py, stepX / 2, stepY / 2);
    }
  }

  const tmpl = templates();
  const count = OCRB_TEMPLATES_B64.length;
  const correlations = new Float32Array(count);
  correlations.fill(-1);
  const window = new Float32Array(CELL_SIZE);
  const best = new Float32Array(CELL_SIZE);
  let bestScore = -2;
  for (let dy = 0; dy <= 2 * SLACK; dy++) {
    for (let dx = 0; dx <= 2 * SLACK; dx++) {
      let mean = 0;
      for (let r = 0; r < TEMPLATE_HEIGHT; r++) {
        const from = (r + dy) * cols + dx;
        for (let c = 0; c < TEMPLATE_WIDTH; c++) {
          const v = grid[from + c];
          window[r * TEMPLATE_WIDTH + c] = v;
          mean += v;
        }
      }
      mean /= CELL_SIZE;
      let norm = 0;
      for (let i = 0; i < CELL_SIZE; i++) {
        const v = window[i] - mean;
        window[i] = v;
        norm += v * v;
      }
      if (norm < 1e-6) {
        continue;
      }
      const scale = 1 / Math.sqrt(norm);
      for (let i = 0; i < CELL_SIZE; i++) {
        window[i] *= scale;
      }
      let top = -2;
      for (let t = 0; t < count; t++) {
        let dot = 0;
        const base = t * CELL_SIZE;
        for (let i = 0; i < CELL_SIZE; i++) {
          dot += window[i] * tmpl[base + i];
        }
        if (dot > correlations[t]) {
          correlations[t] = dot;
        }
        if (dot > top) {
          top = dot;
        }
      }
      if (top > bestScore) {
        bestScore = top;
        best.set(window);
      }
    }
  }
  if (bestScore < -1) {
    correlations.fill(0);
  }
  return new CellSample(best, correlations);
}
