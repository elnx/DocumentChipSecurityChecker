// Connected dark-pixel blobs that may be MRZ characters.

import { GreyPlane } from './plane';

export class Blob {
  readonly left: number;
  readonly top: number;
  readonly right: number;
  readonly bottom: number;
  readonly area: number;

  constructor(left: number, top: number, right: number, bottom: number, area: number) {
    this.left = left;
    this.top = top;
    this.right = right;
    this.bottom = bottom;
    this.area = area;
  }

  get width(): number {
    return this.right - this.left + 1;
  }

  get height(): number {
    return this.bottom - this.top + 1;
  }

  get centerX(): number {
    return (this.left + this.right + 1) / 2;
  }

  get centerY(): number {
    return (this.top + this.bottom + 1) / 2;
  }
}

export function findBlobs(
  plane: GreyPlane,
  window: number,
  minHeight: number,
  maxHeight: number,
  contrast: number = 12,
  minDifference: number = 10,
  deadline: number = 0
): Blob[] {
  const width = plane.width;
  const height = plane.height;
  const half = Math.floor(window / 2);
  const pixels = plane.pixels;

  const parent: number[] = [];
  const runStart: number[] = [];
  const runEnd: number[] = [];
  const runRow: number[] = [];

  const find = (label: number): number => {
    let root = label;
    while (parent[root] !== root) {
      root = parent[root];
    }
    let at = label;
    while (parent[at] !== root) {
      const next = parent[at];
      parent[at] = root;
      at = next;
    }
    return root;
  };

  let previousFirst = 0;
  let previousCount = 0;
  for (let y = 0; y < height; y++) {
    if ((y & 15) === 0 && deadline > 0 && Date.now() > deadline) {
      return [];
    }
    if (parent.length > 50000) {
      return [];
    }
    const y0 = y - half < 0 ? 0 : y - half;
    const y1 = y + half + 1 > height ? height : y + half + 1;
    const row = y * width;
    const first = runStart.length;
    let start = -1;
    for (let x = 0; x <= width; x++) {
      let dark = false;
      if (x < width) {
        const x0 = x - half < 0 ? 0 : x - half;
        const x1 = x + half + 1 > width ? width : x + half + 1;
        const count = (x1 - x0) * (y1 - y0);
        const sum = plane.boxSum(x0, y0, x1, y1);
        const value = pixels[row + x];
        dark = value * count * 100 < sum * (100 - contrast) &&
          sum - value * count >= minDifference * count;
      }
      if (dark && start < 0) {
        start = x;
      } else if (!dark && start >= 0) {
        const label = parent.length;
        parent.push(label);
        runStart.push(start);
        runEnd.push(x - 1);
        runRow.push(y);
        for (let i = previousFirst; i < previousFirst + previousCount; i++) {
          if (runStart[i] <= x && runEnd[i] >= start - 1) {
            const a = find(i);
            const b = find(label);
            if (a !== b) {
              parent[a > b ? a : b] = a > b ? b : a;
            }
          }
        }
        start = -1;
      }
    }
    previousFirst = first;
    previousCount = runStart.length - first;
  }

  const runs = parent.length;
  if (runs > 200000) {
    return [];
  }
  const left: number[] = new Array<number>(runs).fill(1 << 30);
  const top: number[] = new Array<number>(runs).fill(1 << 30);
  const right: number[] = new Array<number>(runs).fill(-1);
  const bottom: number[] = new Array<number>(runs).fill(-1);
  const area: number[] = new Array<number>(runs).fill(0);
  for (let i = 0; i < runs; i++) {
    const root = find(i);
    if (runStart[i] < left[root]) {
      left[root] = runStart[i];
    }
    if (runEnd[i] > right[root]) {
      right[root] = runEnd[i];
    }
    if (runRow[i] < top[root]) {
      top[root] = runRow[i];
    }
    if (runRow[i] > bottom[root]) {
      bottom[root] = runRow[i];
    }
    area[root] += runEnd[i] - runStart[i] + 1;
  }

  const blobs: Blob[] = [];
  for (let i = 0; i < runs; i++) {
    if (parent[i] !== i) {
      continue;
    }
    const h = bottom[i] - top[i] + 1;
    const w = right[i] - left[i] + 1;
    if (h < minHeight || h > maxHeight || w > h * 4) {
      continue;
    }
    if (area[i] * 14 < w * h) {
      continue;
    }
    blobs.push(new Blob(left[i], top[i], right[i], bottom[i], area[i]));
  }
  return blobs;
}
