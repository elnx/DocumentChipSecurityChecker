// HarmonyOS platform services: random, assets, file picker, clipboard, links.

import { common } from '@kit.AbilityKit';
import { cryptoFramework } from '@kit.CryptoArchitectureKit';
import { util } from '@kit.ArkTS';
import { fileIo as fs, picker } from '@kit.CoreFileKit';
import { pasteboard } from '@kit.BasicServicesKit';
import { promptAction } from '@kit.ArkUI';
import { setRandomProvider } from '../core/bytes';
import { I18n } from './i18n';

let initialized: boolean = false;

export function initPlatform(): void {
  if (initialized) {
    return;
  }
  initialized = true;
  const random = cryptoFramework.createRandom();
  setRandomProvider((length: number): Uint8Array => {
    const blob = random.generateRandomSync(length);
    return blob.data;
  });
}

export function showToast(message: string): void {
  try {
    promptAction.showToast({ message: message, duration: 2500 });
  } catch (e) {
    // Toast is best effort.
  }
}

export async function copyText(text: string): Promise<void> {
  const data = pasteboard.createData(pasteboard.MIMETYPE_TEXT_PLAIN, text);
  await pasteboard.getSystemPasteboard().setData(data);
}

export async function loadRawText(context: common.UIAbilityContext, name: string): Promise<string> {
  const bytes = await context.resourceManager.getRawFileContent(name);
  const decoder = util.TextDecoder.create('utf-8', { ignoreBOM: true });
  return decoder.decodeToString(bytes);
}

export async function loadRawBytes(
  context: common.UIAbilityContext,
  name: string
): Promise<Uint8Array | null> {
  try {
    const bytes = await context.resourceManager.getRawFileContent(name);
    return bytes;
  } catch (e) {
    return null;
  }
}

export class ImportedFile {
  readonly name: string;
  readonly bytes: Uint8Array;

  constructor(name: string, bytes: Uint8Array) {
    this.name = name;
    this.bytes = bytes;
  }
}

export async function pickDocument(context: common.UIAbilityContext): Promise<ImportedFile | null> {
  const documentPicker = new picker.DocumentViewPicker(context);
  const options = new picker.DocumentSelectOptions();
  options.maxSelectNumber = 1;
  const uris = await documentPicker.select(options);
  if (uris.length === 0) {
    return null;
  }
  const uri = uris[0];
  const file = fs.openSync(uri, fs.OpenMode.READ_ONLY);
  try {
    const stat = fs.statSync(file.fd);
    const size = stat.size;
    if (size <= 0) {
      throw new Error(I18n.t('selected_empty'));
    }
    if (size > 512 * 1024) {
      throw new Error(I18n.t2('file_too_large', size, 524288));
    }
    const buffer = new ArrayBuffer(size);
    const read = fs.readSync(file.fd, buffer);
    const bytes = new Uint8Array(buffer, 0, read);
    return new ImportedFile(uri, bytes);
  } finally {
    fs.closeSync(file);
  }
}

export async function saveDocument(
  context: common.UIAbilityContext,
  filename: string,
  bytes: Uint8Array
): Promise<string | null> {
  const documentPicker = new picker.DocumentViewPicker(context);
  const options = new picker.DocumentSaveOptions();
  options.newFileNames = [filename];
  const uris = await documentPicker.save(options);
  if (uris.length === 0) {
    return null;
  }
  const file = fs.openSync(uris[0], fs.OpenMode.READ_WRITE | fs.OpenMode.CREATE);
  try {
    const buffer = new ArrayBuffer(bytes.length);
    new Uint8Array(buffer).set(bytes);
    fs.writeSync(file.fd, buffer);
  } finally {
    fs.closeSync(file);
  }
  return uris[0];
}

export async function openExternalUrl(
  context: common.UIAbilityContext,
  url: string
): Promise<boolean> {
  try {
    await context.openLink(url);
    return true;
  } catch (e) {
    try {
      await copyText(url);
      showToast(I18n.t('toast_url_copied'));
    } catch (copyError) {
      showToast(I18n.t('toast_url_open_failed'));
    }
    return false;
  }
}
