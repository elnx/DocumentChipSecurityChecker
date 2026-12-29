// Locating MRZ text lines and the character lattice from blobs.

import { Blob } from './blobs';
import { MrzFormat, formatLineLength } from '../core/mrz';

export class CellGeometry {
  readonly x: number;
  readonly y: number;
  readonly pitch: number;
  readonly height: number;
  readonly angle: number;

  constructor(x: number, y: number, pitch: number, height: number, angle: number) {
    this.x = x;
    this.y = y;
    this.pitch = pitch;
    this.height = height;
    this.angle = angle;
  }

  scaled(factor: number): CellGeometry {
    return new CellGeometry(
      this.x * factor, this.y * factor, this.pitch * factor,
      this.height * factor, this.angle
    );
  }
}

export class MrzLayout {
  readonly format: MrzFormat;
  readonly cells: CellGeometry[][];

  constructor(format: MrzFormat, cells: CellGeometry[][]) {
    this.format = format;
    this.cells = cells;
  }

  scaled(factor: number): MrzLayout {
    if (factor === 1) {
      return this;
    }
    const lines: CellGeometry[][] = [];
    for (let i = 0; i < this.cells.length; i++) {
      const line: CellGeometry[] = [];
      for (let j = 0; j < this.cells[i].length; j++) {
        line.push(this.cells[i][j].scaled(factor));
      }
      lines.push(line);
    }
    return new MrzLayout(this.format, lines);
  }
}

export class TextLine {
  readonly blobs: Blob[];
  readonly slope: number;
  readonly intercept: number;
  readonly charHeight: number;
  readonly pitch: number;

  constructor(
    blobs: Blob[],
    slope: number,
    intercept: number,
    charHeight: number,
    pitch: number
  ) {
    this.blobs = blobs;
    this.slope = slope;
    this.intercept = intercept;
    this.charHeight = charHeight;
    this.pitch = pitch;
  }

  baselineAt(x: number): number {
    return this.intercept + this.slope * x;
  }

  get startX(): number {
    return this.blobs[0].centerX;
  }

  get endX(): number {
    return this.blobs[this.blobs.length - 1].centerX;
  }

  get count(): number {
    return (this.endX - this.startX) / this.pitch + 1;
  }

  get middleY(): number {
    return this.baselineAt((this.startX + this.endX) / 2);
  }
}

export function findLayout(lines: TextLine[]): MrzLayout | null {
  return bestBlock(lines);
}

export function findLines(blobs: Blob[]): TextLine[] {
  if (blobs.length > 1000) {
    return [];
  }
  const chains = mergeChains(chainsOf(blobs));
  const lines: TextLine[] = [];
  for (let i = 0; i < chains.length; i++) {
    const chain = chains[i];
    if (chain.length < 8) {
      continue;
    }
    const line = fit(chain);
    if (line !== null && line.count >= 24) {
      lines.push(line);
    }
  }
  lines.sort((a: TextLine, b: TextLine): number => a.middleY - b.middleY);
  return lines;
}

function chainsOf(blobs: Blob[]): Blob[][] {
  const sorted = blobs.slice();
  sorted.sort((a: Blob, b: Blob): number => a.left - b.left);
  const n = sorted.length;
  const next: number[] = new Array<number>(n).fill(-1);
  const nextScore: number[] = new Array<number>(n).fill(Number.POSITIVE_INFINITY);
  const previous: number[] = new Array<number>(n).fill(-1);
  const previousScore: number[] = new Array<number>(n).fill(Number.POSITIVE_INFINITY);
  for (let i = 0; i < n; i++) {
    const a = sorted[i];
    for (let j = i + 1; j < n; j++) {
      const b = sorted[j];
      const tall = Math.max(a.height, b.height);
      if (b.left > a.right + tall * 1.1) {
        break;
      }
      if (b.centerX < a.centerX + tall * 0.3) {
        continue;
      }
      if (Math.min(a.height, b.height) < tall * 0.5) {
        continue;
      }
      const dy = Math.abs(b.centerY - a.centerY);
      if (dy > tall * 0.3) {
        continue;
      }
      const score = (b.centerX - a.centerX) + dy * 3;
      if (score < nextScore[i]) {
        nextScore[i] = score;
        next[i] = j;
      }
    }
    const j = next[i];
    if (j >= 0 && nextScore[i] < previousScore[j]) {
      previousScore[j] = nextScore[i];
      previous[j] = i;
    }
  }
  const chains: Blob[][] = [];
  for (let i = 0; i < n; i++) {
    const p = previous[i];
    if (p >= 0 && next[p] === i) {
      continue;
    }
    const chain: Blob[] = [];
    let at = i;
    while (true) {
      chain.push(sorted[at]);
      const j = next[at];
      if (j < 0 || previous[j] !== at) {
        break;
      }
      at = j;
    }
    chains.push(chain);
  }
  return chains;
}

function mergeChains(chains: Blob[][]): Blob[][] {
  const long: Blob[][] = [];
  for (let i = 0; i < chains.length; i++) {
    if (chains[i].length >= 4) {
      long.push(chains[i]);
    }
  }
  long.sort((a: Blob[], b: Blob[]): number => a[0].left - b[0].left);
  const used: boolean[] = new Array<boolean>(long.length).fill(false);
  const merged: Blob[][] = [];
  for (let i = 0; i < long.length; i++) {
    if (used[i]) {
      continue;
    }
    const chain = long[i].slice();
    used[i] = true;
    let joined = true;
    while (joined) {
      joined = false;
      const last = chain[chain.length - 1];
      const tall = typicalHeight(chain);
      const xs: number[] = [];
      const ys: number[] = [];
      for (let k = 0; k < chain.length; k++) {
        xs.push(chain[k].centerX);
        ys.push(chain[k].centerY);
      }
      const lineFit = leastSquares(xs, ys);
      for (let j = 0; j < long.length; j++) {
        if (used[j]) {
          continue;
        }
        const first = long[j][0];
        const gap = first.left - last.right;
        if (gap < 0 || gap > tall * 5) {
          continue;
        }
        const expected = lineFit.intercept + lineFit.slope * first.centerX;
        if (Math.abs(first.centerY - expected) > tall * 0.35) {
          continue;
        }
        const other = typicalHeight(long[j]);
        if (other < tall * 0.8 || other > tall * 1.25) {
          continue;
        }
        for (let k = 0; k < long[j].length; k++) {
          chain.push(long[j][k]);
        }
        used[j] = true;
        joined = true;
        break;
      }
    }
    merged.push(chain);
  }
  return merged;
}

function typicalHeight(chain: Blob[]): number {
  const heights: number[] = [];
  for (let i = 0; i < chain.length; i++) {
    heights.push(chain[i].height);
  }
  heights.sort((a: number, b: number): number => a - b);
  return heights[Math.floor((heights.length * 9) / 10)];
}

function median(values: number[]): number {
  const sorted = values.slice();
  sorted.sort((a: number, b: number): number => a - b);
  return sorted[Math.floor(sorted.length / 2)];
}

class SlopeIntercept {
  readonly slope: number;
  readonly intercept: number;

  constructor(slope: number, intercept: number) {
    this.slope = slope;
    this.intercept = intercept;
  }
}

function fit(chain: Blob[]): TextLine | null {
  const typical = typicalHeight(chain);
  const tall: Blob[] = [];
  for (let i = 0; i < chain.length; i++) {
    const b = chain[i];
    if (b.height >= typical * 0.85 && b.height <= typical * 1.25 &&
      b.width <= typical * 1.3) {
      tall.push(b);
    }
  }
  if (tall.length < 5) {
    return null;
  }
  let xs: number[] = [];
  let ys: number[] = [];
  for (let i = 0; i < tall.length; i++) {
    xs.push(tall[i].centerX);
    ys.push(tall[i].bottom + 1.0);
  }
  let lineFit = leastSquares(xs, ys);
  const kept: Blob[] = [];
  for (let i = 0; i < tall.length; i++) {
    const b = tall[i];
    if (Math.abs(b.bottom + 1 - (lineFit.intercept + lineFit.slope * b.centerX)) <=
      typical * 0.15) {
      kept.push(b);
    }
  }
  if (kept.length >= 5 && kept.length < tall.length) {
    xs = [];
    ys = [];
    for (let i = 0; i < kept.length; i++) {
      xs.push(kept[i].centerX);
      ys.push(kept[i].bottom + 1.0);
    }
    lineFit = leastSquares(xs, ys);
  }
  const heights: number[] = [];
  for (let i = 0; i < kept.length; i++) {
    heights.push(kept[i].height);
  }
  const height = median(heights);
  const steps: number[] = [];
  for (let i = 1; i < chain.length; i++) {
    const a = chain[i - 1];
    const b = chain[i];
    if (a.width <= height * 1.1 && b.width <= height * 1.1) {
      steps.push(b.centerX - a.centerX);
    }
  }
  if (steps.length < 4) {
    return null;
  }
  const med = median(steps);
  const close: number[] = [];
  for (let i = 0; i < steps.length; i++) {
    if (steps[i] > med * 0.75 && steps[i] < med * 1.25) {
      close.push(steps[i]);
    }
  }
  let sum = 0;
  for (let i = 0; i < close.length; i++) {
    sum += close[i];
  }
  const pitch = sum / close.length;
  return new TextLine(chain, lineFit.slope, lineFit.intercept, height, pitch);
}

function leastSquares(xs: number[], ys: number[]): SlopeIntercept {
  const n = xs.length;
  let sx = 0;
  let sy = 0;
  for (let i = 0; i < n; i++) {
    sx += xs[i];
    sy += ys[i];
  }
  const mx = sx / n;
  const my = sy / n;
  let sxx = 0;
  let sxy = 0;
  for (let i = 0; i < n; i++) {
    sxx += (xs[i] - mx) * (xs[i] - mx);
    sxy += (xs[i] - mx) * (ys[i] - my);
  }
  const slope = sxx === 0 ? 0 : sxy / sxx;
  return new SlopeIntercept(slope, my - slope * mx);
}

class BestBlock {
  readonly cost: number;
  readonly lines: TextLine[];
  readonly format: MrzFormat;

  constructor(cost: number, lines: TextLine[], format: MrzFormat) {
    this.cost = cost;
    this.lines = lines;
    this.format = format;
  }
}

function bestBlock(lines: TextLine[]): MrzLayout | null {
  let best: BestBlock | null = null;
  for (let i = 0; i < lines.length; i++) {
    const sizes: number[] = [3, 2];
    for (let s = 0; s < sizes.length; s++) {
      const size = sizes[s];
      if (i + size > lines.length) {
        continue;
      }
      const group = lines.slice(i, i + size);
      if (!alike(group)) {
        continue;
      }
      const counts: number[] = [];
      for (let k = 0; k < group.length; k++) {
        counts.push(group[k].count);
      }
      let total = 0;
      for (let k = 0; k < counts.length; k++) {
        total += counts[k];
      }
      const mean = total / size;
      let format: MrzFormat;
      if (size === 3) {
        format = MrzFormat.TD1;
      } else {
        format = mean > 40 ? MrzFormat.TD3 : MrzFormat.TD2;
      }
      const n = formatLineLength(format);
      let longest = counts[0];
      for (let k = 1; k < counts.length; k++) {
        if (counts[k] > longest) {
          longest = counts[k];
        }
      }
      const miss = Math.abs(longest - n);
      if (miss > 2.5) {
        continue;
      }
      const cost = miss + (size === 3 ? 0 : 1.5);
      if (best === null || cost < best.cost) {
        best = new BestBlock(cost, group, format);
      }
    }
  }
  if (best === null) {
    return null;
  }
  return lattice(best.lines, best.format);
}

function alike(group: TextLine[]): boolean {
  const first = group[0];
  for (let i = 1; i < group.length; i++) {
    const above = group[i - 1];
    const line = group[i];
    const pitch = line.pitch / first.pitch;
    const height = line.charHeight / first.charHeight;
    if (pitch < 0.85 || pitch > 1.18) {
      return false;
    }
    if (height < 0.7 || height > 1.4) {
      return false;
    }
    if (Math.abs(line.slope - first.slope) > 0.05) {
      return false;
    }
    const spacing = line.middleY - above.middleY;
    const h = (line.charHeight + above.charHeight) / 2;
    if (spacing < h * 1.2 || spacing > h * 2.9) {
      return false;
    }
    const mid = (line.startX + line.endX) / 2 - (above.startX + above.endX) / 2;
    if (Math.abs(mid) > first.pitch * 12) {
      return false;
    }
  }
  return true;
}

function lattice(lines: TextLine[], format: MrzFormat): MrzLayout {
  const n = formatLineLength(format);
  const whole: TextLine[] = [];
  for (let i = 0; i < lines.length; i++) {
    if (Math.abs(lines[i].count - n) < 0.6) {
      whole.push(lines[i]);
    }
  }
  const reference = whole.length > 0 ? whole : lines;
  const slopes: number[] = [];
  for (let i = 0; i < lines.length; i++) {
    slopes.push(lines[i].slope);
  }
  const slope = median(slopes);
  let start = 0;
  let pitch = 0;
  for (let i = 0; i < reference.length; i++) {
    const line = reference[i];
    const p = whole.length > 0 ? (line.endX - line.startX) / (n - 1) : line.pitch;
    start += line.startX + slope * line.middleY;
    pitch += p;
  }
  start /= reference.length;
  pitch /= reference.length;
  const cells: CellGeometry[][] = [];
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    const own = whole.indexOf(line) >= 0;
    const lineStart = own ? line.startX : start - slope * line.middleY;
    const linePitch = own ? (line.endX - line.startX) / (n - 1) : pitch;
    const position = refine(line, lineStart, linePitch, n);
    const angle = Math.atan(line.slope);
    const lineCells: CellGeometry[] = [];
    for (let k = 0; k < n; k++) {
      const x = position(k);
      lineCells.push(new CellGeometry(
        x,
        line.baselineAt(x),
        (position(k + 0.5) - position(k - 0.5)) * Math.sqrt(1 + slope * slope),
        line.charHeight,
        angle
      ));
    }
    cells.push(lineCells);
  }
  return new MrzLayout(format, cells);
}

function refine(
  line: TextLine,
  start: number,
  pitch: number,
  n: number
): (i: number) => number {
  const slots: number[] = [];
  const xs: number[] = [];
  for (let i = 0; i < line.blobs.length; i++) {
    const blob = line.blobs[i];
    if (blob.width > line.charHeight * 1.2) {
      continue;
    }
    const at = (blob.centerX - start) / pitch;
    const slot = Math.round(at);
    if (slot < 0 || slot >= n || Math.abs(at - slot) > 0.3) {
      continue;
    }
    slots.push(slot);
    xs.push(blob.centerX);
  }
  const linear = (i: number): number => start + pitch * i;
  if (slots.length < 8) {
    return linear;
  }
  let low = slots[0];
  let high = slots[0];
  for (let i = 1; i < slots.length; i++) {
    if (slots[i] < low) {
      low = slots[i];
    }
    if (slots[i] > high) {
      high = slots[i];
    }
  }
  if (high - low < n / 2) {
    return linear;
  }
  const fit = quadratic(slots, xs);
  if (fit === null) {
    return linear;
  }
  if (Math.abs(fit.c * n) > pitch * 0.2) {
    return linear;
  }
  return (i: number): number => fit.a + fit.b * i + fit.c * i * i;
}

class Quadratic {
  readonly a: number;
  readonly b: number;
  readonly c: number;

  constructor(a: number, b: number, c: number) {
    this.a = a;
    this.b = b;
    this.c = c;
  }
}

function quadratic(ts: number[], xs: number[]): Quadratic | null {
  const s: number[] = new Array<number>(5).fill(0);
  const y: number[] = new Array<number>(3).fill(0);
  for (let i = 0; i < ts.length; i++) {
    let power = 1;
    for (let k = 0; k < 5; k++) {
      s[k] += power;
      if (k < 3) {
        y[k] += xs[i] * power;
      }
      power *= ts[i];
    }
  }
  const s0 = s[0];
  const s1 = s[1];
  const s2 = s[2];
  const s3 = s[3];
  const s4 = s[4];
  const y0 = y[0];
  const y1 = y[1];
  const y2 = y[2];
  const det = (a: number, b: number, c: number, d: number, e: number, f: number,
    g: number, h: number, k: number): number =>
    a * (e * k - f * h) - b * (d * k - f * g) + c * (d * h - e * g);
  const d = det(s0, s1, s2, s1, s2, s3, s2, s3, s4);
  if (Math.abs(d) < 1e-9) {
    return null;
  }
  return new Quadratic(
    det(y0, s1, s2, y1, s2, s3, y2, s3, s4) / d,
    det(s0, y0, s2, s1, y1, s3, s2, y2, s4) / d,
    det(s0, s1, y0, s1, s2, y1, s2, s3, y2) / d
  );
}
