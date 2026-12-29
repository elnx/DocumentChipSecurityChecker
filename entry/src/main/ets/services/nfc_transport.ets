// HarmonyOS NFC ISO-DEP transport using foreground reader mode.

import { common, bundleManager } from '@kit.AbilityKit';
import { BusinessError } from '@kit.BasicServicesKit';
import { nfcController, tag } from '@kit.ConnectivityKit';
import { CardTransport, CardTransportException } from '../nfc/apdu';

export enum NfcAvailability {
  AVAILABLE,
  DISABLED,
  NOT_SUPPORTED
}

export class NfcCancelledException extends Error {
  constructor() {
    super('NFC scan cancelled');
    this.name = 'NfcCancelledException';
  }
}

type TagCallback = (err: BusinessError, tagInfo: tag.TagInfo) => void;

export class NfcTransport implements CardTransport {
  private readonly isoDep: tag.IsoDepTag;
  private readonly elementName: bundleManager.ElementName;
  private readonly callback: TagCallback;
  private released: boolean = false;

  private static current: NfcTransport | null = null;
  private static pendingActive: boolean = false;
  private static pendingReject: ((error: Object) => void) | null = null;
  private static pendingElement: bundleManager.ElementName | null = null;
  private static pendingCallback: TagCallback | null = null;
  private static pendingTimer: number = -1;

  private constructor(
    isoDep: tag.IsoDepTag,
    elementName: bundleManager.ElementName,
    callback: TagCallback
  ) {
    this.isoDep = isoDep;
    this.elementName = elementName;
    this.callback = callback;
  }

  static availability(): NfcAvailability {
    if (!canIUse('SystemCapability.Communication.NFC.Core') ||
      !canIUse('SystemCapability.Communication.NFC.Tag')) {
      return NfcAvailability.NOT_SUPPORTED;
    }
    try {
      return nfcController.isNfcOpen() ? NfcAvailability.AVAILABLE : NfcAvailability.DISABLED;
    } catch (e) {
      return NfcAvailability.NOT_SUPPORTED;
    }
  }

  static async connect(
    context: common.UIAbilityContext,
    pollTimeoutMs: number = 30000
  ): Promise<NfcTransport> {
    await NfcTransport.cancel();
    const info = context.abilityInfo;
    const elementName: bundleManager.ElementName = {
      bundleName: info.bundleName,
      moduleName: info.moduleName,
      abilityName: info.name
    };

    return new Promise<NfcTransport>((resolve, reject) => {
      const rejectWith = (error: Object): void => {
        reject(error);
      };
      NfcTransport.pendingActive = true;
      NfcTransport.pendingReject = rejectWith;
      NfcTransport.pendingElement = elementName;

      const callback: TagCallback = (err: BusinessError, tagInfo: tag.TagInfo): void => {
        if (!NfcTransport.pendingActive) {
          return;
        }
        NfcTransport.pendingActive = false;
        if (NfcTransport.pendingTimer >= 0) {
          clearTimeout(NfcTransport.pendingTimer);
          NfcTransport.pendingTimer = -1;
        }
        NfcTransport.pendingReject = null;
        NfcTransport.pendingElement = null;
        NfcTransport.pendingCallback = null;

        if (err) {
          rejectWith(new CardTransportException('NFC read error: ' + err.message));
          return;
        }
        try {
          if (tagInfo.technology.indexOf(tag.ISO_DEP) < 0) {
            NfcTransport.unregister(elementName, callback);
            rejectWith(new CardTransportException('The tag does not support ISO-DEP'));
            return;
          }
          const isoDep = tag.getIsoDep(tagInfo);
          isoDep.connect();
          isoDep.setTimeout(5000);
          const transport = new NfcTransport(isoDep, elementName, callback);
          NfcTransport.current = transport;
          resolve(transport);
        } catch (e) {
          NfcTransport.unregister(elementName, callback);
          let message = 'Could not open NFC tag';
          if (e instanceof Error) {
            message = e.message;
          }
          rejectWith(new CardTransportException(message));
        }
      };

      NfcTransport.pendingCallback = callback;
      try {
        tag.on('readerMode', elementName, [tag.NFC_A, tag.NFC_B, tag.NFC_F], callback);
      } catch (e) {
        NfcTransport.pendingActive = false;
        NfcTransport.pendingReject = null;
        NfcTransport.pendingElement = null;
        NfcTransport.pendingCallback = null;
        let message = 'Could not enable NFC reader mode';
        if (e instanceof Error) {
          message = e.message;
        }
        rejectWith(new CardTransportException(message));
        return;
      }

      NfcTransport.pendingTimer = setTimeout((): void => {
        if (!NfcTransport.pendingActive) {
          return;
        }
        NfcTransport.pendingActive = false;
        NfcTransport.pendingTimer = -1;
        const pendingReject = NfcTransport.pendingReject;
        NfcTransport.pendingElement = null;
        NfcTransport.pendingCallback = null;
        NfcTransport.pendingReject = null;
        NfcTransport.unregister(elementName, callback);
        if (pendingReject !== null) {
          pendingReject(new CardTransportException('No NFC tag detected. Hold the phone flat against the passport chip.'));
        }
      }, pollTimeoutMs);
    });
  }

  static async cancel(): Promise<void> {
    if (NfcTransport.pendingActive) {
      NfcTransport.pendingActive = false;
      if (NfcTransport.pendingTimer >= 0) {
        clearTimeout(NfcTransport.pendingTimer);
        NfcTransport.pendingTimer = -1;
      }
      const element = NfcTransport.pendingElement;
      const callback = NfcTransport.pendingCallback;
      const reject = NfcTransport.pendingReject;
      NfcTransport.pendingElement = null;
      NfcTransport.pendingCallback = null;
      NfcTransport.pendingReject = null;
      NfcTransport.unregister(element, callback);
      if (reject !== null) {
        reject(new NfcCancelledException());
      }
    }
    const current = NfcTransport.current;
    if (current !== null) {
      current.finish();
    }
  }

  private static unregister(
    element: bundleManager.ElementName | null,
    callback: TagCallback | null
  ): void {
    if (element === null) {
      return;
    }
    try {
      if (callback !== null) {
        tag.off('readerMode', element, callback);
      } else {
        tag.off('readerMode', element);
      }
    } catch (e) {
      // Reader mode was not registered or is already gone.
    }
  }

  async transmit(command: Uint8Array): Promise<Uint8Array> {
    if (this.released) {
      throw new CardTransportException('The NFC session has ended');
    }
    const data: number[] = [];
    for (let i = 0; i < command.length; i++) {
      data.push(command[i]);
    }
    try {
      const response = await this.isoDep.transmit(data);
      const out = new Uint8Array(response.length);
      for (let i = 0; i < response.length; i++) {
        out[i] = response[i] & 0xFF;
      }
      return out;
    } catch (e) {
      let message = 'NFC I/O failed';
      if (e instanceof Error) {
        message = e.message;
      }
      throw new CardTransportException(message);
    }
  }

  finish(): void {
    if (this.released) {
      return;
    }
    this.released = true;
    if (NfcTransport.current === this) {
      NfcTransport.current = null;
    }
    try {
      this.isoDep.resetConnection();
    } catch (e) {
      // Best effort teardown.
    }
    NfcTransport.unregister(this.elementName, this.callback);
  }
}
