import { common } from '@kit.AbilityKit';
import { router } from '@kit.ArkUI';
import { openExternalUrl } from '../services/platform';
import { I18n } from '../services/i18n';

const BLOG_URL: string =
  'https://blog.hboeck.de/archives/911-Insecure-RSA-Keys-in-Chinas-Passport-issuing-certificates.html';
const REPO_URL: string = 'https://github.com/cyyself/PassportChecker';

@Entry
@ComponentV2
struct Help {
  aboutToAppear(): void {
    const context = getContext(this) as common.UIAbilityContext;
    I18n.init(context);
  }

  private async handleOpenUrl(url: string): Promise<void> {
    const context = getContext(this) as common.UIAbilityContext;
    await openExternalUrl(context, url);
  }

  build() {
    Column() {
      Row() {
        Button(I18n.t('help_back'))
          .height(34).fontSize(13).fontColor('#1A56DB').backgroundColor('#E8F0FE')
          .onClick((): void => {
            router.back();
          })
        Text(I18n.t('help_title'))
          .fontSize(22).fontWeight(FontWeight.Bold).fontColor('#202124')
          .layoutWeight(1).textAlign(TextAlign.Center)
        Blank().width(60)
      }
      .width('100%')
      .height(56)
      .padding({ left: 16, right: 16 })
      .backgroundColor('#FFFFFF')
      .alignItems(VerticalAlign.Center)

      Scroll() {
        Column() {
          Column() {
            Text(I18n.t('help_disclaimer_title'))
              .fontSize(16).fontWeight(FontWeight.Bold).fontColor('#202124')
              .width('100%')
            Text(I18n.t('help_disclaimer_body'))
              .fontSize(13).fontColor('#3C4043').margin({ top: 8 }).lineHeight(19)
              .width('100%')
          }
          .width('100%').padding(16).backgroundColor('#FFFFFF').borderRadius(12)
          .border({ width: 1, color: '#E0E3E7' }).margin({ top: 12 })
          .alignItems(HorizontalAlign.Start)

          Column() {
            Text(I18n.t('help_mrz_title'))
              .fontSize(16).fontWeight(FontWeight.Bold).fontColor('#202124')
              .width('100%')
            Text(I18n.t('help_mrz_body'))
              .fontSize(13).fontColor('#3C4043').margin({ top: 8 }).lineHeight(19)
              .width('100%')
          }
          .width('100%').padding(16).backgroundColor('#FFFFFF').borderRadius(12)
          .border({ width: 1, color: '#E0E3E7' }).margin({ top: 12 })
          .alignItems(HorizontalAlign.Start)

          Column() {
            Text(I18n.t('help_dg_title'))
              .fontSize(16).fontWeight(FontWeight.Bold).fontColor('#202124')
              .width('100%')
            Text(I18n.t('help_dg_body'))
              .fontSize(13).fontColor('#3C4043').margin({ top: 8 }).lineHeight(19)
              .width('100%')
          }
          .width('100%').padding(16).backgroundColor('#FFFFFF').borderRadius(12)
          .border({ width: 1, color: '#E0E3E7' }).margin({ top: 12 })
          .alignItems(HorizontalAlign.Start)

          Column() {
            Text(I18n.t('help_about_title'))
              .fontSize(16).fontWeight(FontWeight.Bold).fontColor('#202124')
              .width('100%')
            Text(I18n.t('help_about_body'))
              .fontSize(13).fontColor('#3C4043').margin({ top: 8 }).lineHeight(19)
              .width('100%')

            Button(I18n.t('help_original_project'))
              .width('100%').height(44).fontSize(14).fontColor('#1A56DB')
              .backgroundColor('#FFFFFF').border({ width: 1, color: '#1A56DB' })
              .margin({ top: 14 })
              .onClick((): void => {
                this.handleOpenUrl(REPO_URL);
              })

            Button(I18n.t('help_vulnerability_report'))
              .width('100%').height(44).fontSize(14).fontColor('#1A56DB')
              .backgroundColor('#FFFFFF').border({ width: 1, color: '#1A56DB' })
              .margin({ top: 10 })
              .onClick((): void => {
                this.handleOpenUrl(BLOG_URL);
              })
          }
          .width('100%').padding(16).backgroundColor('#FFFFFF').borderRadius(12)
          .border({ width: 1, color: '#E0E3E7' }).margin({ top: 12 })
          .alignItems(HorizontalAlign.Start)

          Column() {
            Text(I18n.t('help_license_title'))
              .fontSize(16).fontWeight(FontWeight.Bold).fontColor('#202124')
              .width('100%')
            Text(I18n.t('help_license_summary'))
              .fontSize(13).fontColor('#3C4043').margin({ top: 8 }).lineHeight(19)
              .width('100%')
            Text(I18n.t('help_license_text'))
              .fontSize(11).fontColor('#5F6368').margin({ top: 12 }).lineHeight(16)
              .width('100%')
          }
          .width('100%').padding(16).backgroundColor('#FFFFFF').borderRadius(12)
          .border({ width: 1, color: '#E0E3E7' }).margin({ top: 12 })
          .alignItems(HorizontalAlign.Start)
        }
        .width('100%')
        .padding({ left: 16, right: 16, top: 12, bottom: 24 })
      }
      .width('100%')
      .layoutWeight(1)
      .align(Alignment.Top)
    }
    .width('100%')
    .height('100%')
    .backgroundColor('#F2F4F7')
  }
}
