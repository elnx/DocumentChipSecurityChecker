// Taskpool entry point for off-thread MRZ recognition.

import { recognizeGreyPixels } from './recognize_core';

@Concurrent
export function recognizeGreyConcurrent(
  buffer: ArrayBuffer,
  width: number,
  height: number
): string {
  return recognizeGreyPixels(new Uint8Array(buffer), width, height);
}
