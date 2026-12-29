// Holds the MRZ fields produced by the camera scan page until Index consumes them.

import { ScannedMrzFields } from './mrz_camera';

export class MrzScanStore {
  static result: ScannedMrzFields | null = null;
}
