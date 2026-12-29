// In-app camera capture for MRZ scanning. Photos stay in memory: nothing is
// written to the app sandbox or the system media library.

import { abilityAccessCtrl, common, Permissions } from '@kit.AbilityKit';
import { camera } from '@kit.CameraKit';
import { image } from '@kit.ImageKit';
import { BusinessError } from '@kit.BasicServicesKit';
import { display, router, window } from '@kit.ArkUI';
import { recognizeJpegBuffer } from '../services/mrz_camera';
import { MrzScanStore } from '../services/mrz_scan_store';
import { I18n } from '../services/i18n';

class CameraSurfaceController extends XComponentController {
  onCreated: ((surfaceId: string) => void) | null = null;

  onSurfaceCreated(surfaceId: string): void {
    if (this.onCreated !== null) {
      this.onCreated(surfaceId);
    }
  }
}

@Entry
@ComponentV2
struct CameraScan {
  @Local statusMessage: string = '';
  @Local errorMessage: string = '';
  @Local ready: boolean = false;
  @Local capturing: boolean = false;
  @Local previewWidth: number = 360;
  @Local previewHeight: number = 480;

  private surfaceController: CameraSurfaceController = new CameraSurfaceController();
  private cameraInput: camera.CameraInput | null = null;
  private previewOutput: camera.PreviewOutput | null = null;
  private photoOutput: camera.PhotoOutput | null = null;
  private session: camera.Session | null = null;
  private photoCallback: ((err: BusinessError, photo: camera.Photo) => void) | null = null;
  private previewWindow: window.Window | null = null;
  private windowSizeCallback: ((size: window.Size) => void) | null = null;
  private previewAspectRatio: number = 4 / 3;
  private initialized: boolean = false;
  private closed: boolean = false;

  aboutToAppear(): void {
    const context = getContext(this) as common.UIAbilityContext;
    I18n.init(context);
    this.statusMessage = I18n.t('camera_starting');
    try {
      const info = display.getDefaultDisplaySync();
      this.applyPreviewAspect(4 / 3, px2vp(info.width), px2vp(info.height));
    } catch (e) {
      // Keep the default 3:4 preview size.
    }
    this.surfaceController.onCreated = (surfaceId: string): void => {
      this.initCamera(surfaceId);
    };
  }

  private applyPreviewAspect(profileAspect: number, screenW: number, screenH: number): void {
    if (profileAspect <= 0 || screenW <= 0 || screenH <= 0) {
      return;
    }
    const displayAspect = screenH >= screenW ? 1 / profileAspect : profileAspect;
    let w = screenW;
    let h = w / displayAspect;
    if (h > screenH) {
      h = screenH;
      w = h * displayAspect;
    }
    this.previewWidth = w;
    this.previewHeight = h;
  }

  private chooseProfile(profiles: camera.Profile[]): camera.Profile {
    let best: camera.Profile = profiles[0];
    let bestScore = -1;
    for (let i = 0; i < profiles.length; i++) {
      const p = profiles[i];
      const w = p.size.width;
      const h = p.size.height;
      if (w <= 0 || h <= 0 || w > 2048) {
        continue;
      }
      const ratio = w / h;
      const isWide = Math.abs(ratio - 16 / 9) < 0.03;
      const isFourThree = Math.abs(ratio - 4 / 3) < 0.03;
      if (!isWide && !isFourThree) {
        continue;
      }
      const score = w + (isFourThree ? 100000 : 0);
      if (score > bestScore) {
        bestScore = score;
        best = p;
      }
    }
    return best;
  }

  aboutToDisappear(): void {
    this.closed = true;
    this.releaseCamera();
  }

  private async initCamera(surfaceId: string): Promise<void> {
    if (this.initialized || this.closed) {
      return;
    }
    this.initialized = true;
    this.errorMessage = '';
    try {
      const context = getContext(this) as common.UIAbilityContext;
      const permissions: Array<Permissions> = ['ohos.permission.CAMERA'];
      const atManager = abilityAccessCtrl.createAtManager();
      const auth = await atManager.requestPermissionsFromUser(context, permissions);
      if (this.closed) {
        return;
      }
      if (auth.authResults.length === 0 || auth.authResults[0] !== 0) {
        this.errorMessage = I18n.t('camera_permission_required');
        this.statusMessage = '';
        return;
      }

      const manager = camera.getCameraManager(context);
      const devices = manager.getSupportedCameras();
      if (devices.length === 0) {
        this.errorMessage = I18n.t('camera_none');
        this.statusMessage = '';
        return;
      }
      let device: camera.CameraDevice = devices[0];
      for (let i = 0; i < devices.length; i++) {
        if (devices[i].cameraPosition === camera.CameraPosition.CAMERA_POSITION_BACK) {
          device = devices[i];
          break;
        }
      }

      const capability = manager.getSupportedOutputCapability(device, camera.SceneMode.NORMAL_PHOTO);
      if (capability.previewProfiles.length === 0 || capability.photoProfiles.length === 0) {
        this.errorMessage = I18n.t('camera_no_photo');
        this.statusMessage = '';
        return;
      }
      const previewProfile: camera.Profile = this.chooseProfile(capability.previewProfiles);
      const photoProfile: camera.Profile = this.chooseProfile(capability.photoProfiles);
      this.previewAspectRatio = previewProfile.size.width / previewProfile.size.height;
      try {
        const win = await window.getLastWindow(context);
        this.previewWindow = win;
        const rect = win.getWindowProperties().windowRect;
        this.applyPreviewAspect(
          this.previewAspectRatio,
          px2vp(rect.width),
          px2vp(rect.height)
        );
        if (this.windowSizeCallback === null) {
          this.windowSizeCallback = (size: window.Size): void => {
            this.applyPreviewAspect(
              this.previewAspectRatio,
              px2vp(size.width),
              px2vp(size.height)
            );
          };
          win.on('windowSizeChange', this.windowSizeCallback);
        }
      } catch (e) {
        // Fall back to the initial display-based preview size.
      }

      this.cameraInput = manager.createCameraInput(device);
      await this.cameraInput.open();
      if (this.closed) {
        await this.releaseCamera();
        return;
      }
      this.previewOutput = manager.createPreviewOutput(previewProfile, surfaceId);
      this.photoOutput = manager.createPhotoOutput(photoProfile);
      this.photoCallback = (err: BusinessError, photo: camera.Photo): void => {
        this.onPhoto(err, photo);
      };
      this.photoOutput.on('photoAvailable', this.photoCallback);

      const session = manager.createSession<camera.PhotoSession>(camera.SceneMode.NORMAL_PHOTO);
      this.session = session;
      session.beginConfig();
      session.addInput(this.cameraInput);
      session.addOutput(this.previewOutput);
      session.addOutput(this.photoOutput);
      await session.commitConfig();
      await session.start();
      if (this.closed) {
        await this.releaseCamera();
        return;
      }
      this.ready = true;
      this.statusMessage = I18n.t('camera_align');
    } catch (e) {
      this.errorMessage = I18n.t1('camera_failed', this.errorText(e));
      this.statusMessage = '';
      this.ready = false;
      this.releaseCamera();
    }
  }

  private async capture(): Promise<void> {
    if (!this.ready || this.capturing || this.photoOutput === null) {
      return;
    }
    this.capturing = true;
    this.errorMessage = '';
    this.statusMessage = I18n.t('camera_capturing');
    try {
      await this.photoOutput.capture();
    } catch (e) {
      this.capturing = false;
      this.errorMessage = I18n.t1('camera_capture_failed', this.errorText(e));
      this.statusMessage = I18n.t('camera_align');
    }
  }

  private async onPhoto(err: BusinessError, photo: camera.Photo): Promise<void> {
    if (this.closed) {
      try {
        await photo.release();
      } catch (e) {
        // Best effort.
      }
      return;
    }
    if (err !== undefined && err.code !== 0) {
      this.capturing = false;
      this.errorMessage = I18n.t1('camera_capture_failed', err.message);
      this.statusMessage = I18n.t('camera_align');
      return;
    }
    this.statusMessage = I18n.t('camera_recognizing');
    try {
      const component = await photo.main.getComponent(image.ComponentType.JPEG);
      const jpeg = component.byteBuffer.slice(0);
      await photo.release();
      const fields = await recognizeJpegBuffer(jpeg);
      if (this.closed) {
        return;
      }
      if (fields === null) {
        this.capturing = false;
        this.errorMessage = I18n.t('camera_no_mrz');
        this.statusMessage = I18n.t('camera_align');
        return;
      }
      MrzScanStore.result = fields;
      await this.releaseCamera();
      router.back();
    } catch (e) {
      this.capturing = false;
      this.errorMessage = I18n.t1('camera_scan_failed', this.errorText(e));
      this.statusMessage = I18n.t('camera_align');
    }
  }

  private async cancel(): Promise<void> {
    if (this.closed) {
      return;
    }
    this.closed = true;
    await this.releaseCamera();
    router.back();
  }

  private async releaseCamera(): Promise<void> {
    this.ready = false;
    if (this.previewWindow !== null && this.windowSizeCallback !== null) {
      try {
        this.previewWindow.off('windowSizeChange', this.windowSizeCallback);
      } catch (e) {
        // Best effort.
      }
    }
    this.previewWindow = null;
    this.windowSizeCallback = null;
    if (this.photoOutput !== null) {
      try {
        if (this.photoCallback !== null) {
          this.photoOutput.off('photoAvailable', this.photoCallback);
        }
      } catch (e) {
        // Best effort.
      }
    }
    if (this.session !== null) {
      try {
        await this.session.stop();
      } catch (e) {
        // Best effort.
      }
      try {
        await this.session.release();
      } catch (e) {
        // Best effort.
      }
      this.session = null;
    }
    if (this.previewOutput !== null) {
      try {
        await this.previewOutput.release();
      } catch (e) {
        // Best effort.
      }
      this.previewOutput = null;
    }
    if (this.photoOutput !== null) {
      try {
        await this.photoOutput.release();
      } catch (e) {
        // Best effort.
      }
      this.photoOutput = null;
    }
    if (this.cameraInput !== null) {
      try {
        await this.cameraInput.close();
      } catch (e) {
        // Best effort.
      }
      this.cameraInput = null;
    }
    this.photoCallback = null;
  }

  private errorText(e: Object): string {
    if (e instanceof Error) {
      return e.message;
    }
    return String(e);
  }

  build() {
    Stack({ alignContent: Alignment.Center }) {
      XComponent({
        id: 'cameraPreview',
        type: XComponentType.SURFACE,
        controller: this.surfaceController
      })
        .width(this.previewWidth)
        .height(this.previewHeight)

      Column() {
        Row() {
          Button(I18n.t('camera_cancel'))
            .height(40)
            .fontSize(15)
            .fontColor('#FFFFFF')
            .backgroundColor('#80000000')
            .onClick((): void => {
              this.cancel();
            })
        }
        .width('100%')
        .justifyContent(FlexAlign.Start)
        .padding({ left: 16, top: 16 })

        Blank()

        Column() {
          if (this.errorMessage.length > 0) {
            Text(this.errorMessage)
              .fontSize(14)
              .fontColor('#B42318')
              .backgroundColor('#FFF1F0')
              .padding({ left: 12, right: 12, top: 8, bottom: 8 })
              .borderRadius(8)
              .margin({ bottom: 12 })
          }
          if (this.statusMessage.length > 0) {
            Text(this.statusMessage)
              .fontSize(14)
              .fontColor('#FFFFFF')
              .backgroundColor('#80000000')
              .padding({ left: 12, right: 12, top: 8, bottom: 8 })
              .borderRadius(8)
              .margin({ bottom: 12 })
          }
          Button(this.capturing ? I18n.t('camera_processing') : I18n.t('camera_capture'))
            .width('80%')
            .constraintSize({ maxWidth: 360 })
            .height(52)
            .fontSize(17)
            .fontColor('#FFFFFF')
            .backgroundColor(this.ready && !this.capturing ? '#1A56DB' : '#9AA4B2')
            .enabled(this.ready && !this.capturing)
            .onClick((): void => {
              this.capture();
            })
        }
        .width('100%')
        .alignItems(HorizontalAlign.Center)
        .padding({ left: 16, right: 16, bottom: 32 })
      }
      .width('100%')
      .height('100%')
    }
    .width('100%')
    .height('100%')
    .backgroundColor('#000000')
  }
}
