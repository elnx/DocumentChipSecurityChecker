// Level grey image with a summed area table for constant-time box means.

export class GreyPlane {
  readonly width: number;
  readonly height: number;
  readonly pixels: Uint8Array;
  readonly table: Int32Array;

  constructor(width: number, height: number, pixels: Uint8Array) {
    this.width = width;
    this.height = height;
    this.pixels = pixels;
    this.table = summedAreas(width, height, pixels);
  }

  shrink(factor: number): GreyPlane {
    if (factor <= 1) {
      return this;
    }
    const w = Math.floor(this.width / factor);
    const h = Math.floor(this.height / factor);
    const out = new Uint8Array(w * h);
    const area = factor * factor;
    const stride = this.width + 1;
    for (let y = 0; y < h; y++) {
      const top = y * factor * stride;
      const bottom = (y + 1) * factor * stride;
      for (let x = 0; x < w; x++) {
        const left = x * factor;
        const right = left + factor;
        const sum = this.table[bottom + right] - this.table[bottom + left] -
          this.table[top + right] + this.table[top + left];
        out[y * w + x] = Math.floor(sum / area);
      }
    }
    return new GreyPlane(w, h, out);
  }

  boxSum(x0: number, y0: number, x1: number, y1: number): number {
    const stride = this.width + 1;
    return this.table[y1 * stride + x1] - this.table[y1 * stride + x0] -
      this.table[y0 * stride + x1] + this.table[y0 * stride + x0];
  }

  boxMean(x: number, y: number, halfWidth: number, halfHeight: number): number {
    const hw = halfWidth < 0.5 ? 0.5 : halfWidth;
    const hh = halfHeight < 0.5 ? 0.5 : halfHeight;
    const x0 = x - hw;
    const x1 = x + hw;
    const y0 = y - hh;
    const y1 = y + hh;
    const sum = this.at(x1, y1) - this.at(x0, y1) - this.at(x1, y0) + this.at(x0, y0);
    return sum / (4 * hw * hh);
  }

  private at(x: number, y: number): number {
    const maxX = this.width;
    const maxY = this.height;
    const cx = x < 0 ? 0 : (x > maxX ? maxX : x);
    const cy = y < 0 ? 0 : (y > maxY ? maxY : y);
    let ix = Math.floor(cx);
    let iy = Math.floor(cy);
    if (ix >= this.width) {
      ix = this.width - 1;
    }
    if (iy >= this.height) {
      iy = this.height - 1;
    }
    const fx = cx - ix;
    const fy = cy - iy;
    const stride = this.width + 1;
    const i = iy * stride + ix;
    const top = this.table[i] + (this.table[i + 1] - this.table[i]) * fx;
    const bottom = this.table[i + stride] +
      (this.table[i + stride + 1] - this.table[i + stride]) * fx;
    return top + (bottom - top) * fy;
  }
}

function summedAreas(width: number, height: number, pixels: Uint8Array): Int32Array {
  const stride = width + 1;
  const table = new Int32Array(stride * (height + 1));
  for (let y = 0; y < height; y++) {
    let row = 0;
    const from = y * width;
    const above = y * stride;
    const at = above + stride;
    for (let x = 0; x < width; x++) {
      row += pixels[from + x];
      table[at + x + 1] = table[above + x + 1] + row;
    }
  }
  return table;
}
