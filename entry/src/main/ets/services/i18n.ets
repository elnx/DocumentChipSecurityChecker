// Localized string lookup backed by HarmonyOS resource qualifiers (base = English,
// zh_CN = Chinese). System locale automatically selects the resource.

import { common } from '@kit.AbilityKit';
import { resourceManager } from '@kit.LocalizationKit';

export class I18n {
  private static mgr: resourceManager.ResourceManager | null = null;

  static init(context: common.Context): void {
    I18n.mgr = context.resourceManager;
  }

  static t(name: string): string {
    if (I18n.mgr === null) {
      return name;
    }
    try {
      return I18n.mgr.getStringByNameSync(name);
    } catch (e) {
      return name;
    }
  }

  static t1(name: string, a: string | number): string {
    if (I18n.mgr === null) {
      return name;
    }
    try {
      return I18n.mgr.getStringByNameSync(name, String(a));
    } catch (e) {
      return name;
    }
  }

  static t2(name: string, a: string | number, b: string | number): string {
    if (I18n.mgr === null) {
      return name;
    }
    try {
      return I18n.mgr.getStringByNameSync(name, String(a), String(b));
    } catch (e) {
      return name;
    }
  }

  static t3(
    name: string,
    a: string | number,
    b: string | number,
    c: string | number
  ): string {
    if (I18n.mgr === null) {
      return name;
    }
    try {
      return I18n.mgr.getStringByNameSync(name, String(a), String(b), String(c));
    } catch (e) {
      return name;
    }
  }

  static t4(
    name: string,
    a: string | number,
    b: string | number,
    c: string | number,
    d: string | number
  ): string {
    if (I18n.mgr === null) {
      return name;
    }
    try {
      return I18n.mgr.getStringByNameSync(name, String(a), String(b), String(c), String(d));
    } catch (e) {
      return name;
    }
  }

  static t5(
    name: string,
    a: string | number,
    b: string | number,
    c: string | number,
    d: string | number,
    e: string | number
  ): string {
    if (I18n.mgr === null) {
      return name;
    }
    try {
      return I18n.mgr.getStringByNameSync(
        name, String(a), String(b), String(c), String(d), String(e)
      );
    } catch (err) {
      return name;
    }
  }
}
