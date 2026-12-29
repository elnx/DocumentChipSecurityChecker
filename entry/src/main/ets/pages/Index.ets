import { common } from '@kit.AbilityKit';
import { hilog } from '@kit.PerformanceAnalysisKit';
import {
  copyText,
  initPlatform,
  loadRawBytes,
  loadRawText,
  openExternalUrl,
  pickDocument,
  saveDocument,
  showToast
} from '../services/platform';
import {
  NfcAvailability,
  NfcCancelledException,
  NfcTransport
} from '../services/nfc_transport';
import { EfSodReader, PassportScanResult } from '../nfc/ef_sod_reader';
import { IcaoAccessException, IcaoAccessFailure } from '../nfc/apdu';
import { MrzValidator } from '../core/mrz_validator';
import { IcaoAccessKey } from '../core/mrz';
import { SodParser, SodParseResult } from '../core/sod';
import { WeakCertsDatabase } from '../core/weak_certs_db';
import { PkdModuliDatabase } from '../core/pkd_moduli_db';
import { PkdRevokedDatabase } from '../core/pkd_revoked_db';
import {
  AsyncAnalyzeOptions,
  CertificateCheckReport,
  CheckOverallStatus,
  Dg15Status,
  VALID_CHINA_ICAO_CRL_URLS,
  analyzeCertificateAsync
} from '../core/vulnerability_checker';
import { DsCertificateInfo } from '../core/cert';
import { utf8Encode } from '../core/bytes';
import { PassiveAuthSummary } from '../core/passive_auth';
import { router } from '@kit.ArkUI';
import { MrzScanStore } from '../services/mrz_scan_store';
import { I18n } from '../services/i18n';

const DOMAIN: number = 0x0000;
const TAG: string = 'PassportChecker';

const BADKEYS_URL: string = 'https://badkeys.info/';
const FIRST_URL: string = 'https://www.first.org/members/teams/';

@Entry
@ComponentV2
struct Index {
  @Local docNo: string = '';
  @Local dob: string = '';
  @Local doe: string = '';
  @Local clearAfterScan: boolean = true;
  @Local checkDg15: boolean = false;
  @Local fullPassiveAuth: boolean = false;
  @Local isBusy: boolean = false;
  @Local nfcActive: boolean = false;
  @Local statusMessage: string = '';
  @Local errorMessage: string = '';
  @Local dbSummary: string = '';
  @Local showResults: boolean = false;
  @Local report: CertificateCheckReport | null = null;

  private db: WeakCertsDatabase | null = null;
  private pkdModuliBytes: Uint8Array | null = null;
  private pkdModuliCount: number = 0;
  private revokedDb: PkdRevokedDatabase | null = null;
  private rawSodBytes: Uint8Array | null = null;

  aboutToAppear(): void {
    const context = getContext(this) as common.UIAbilityContext;
    I18n.init(context);
    this.dbSummary = I18n.t('db_loading');
    initPlatform();
    this.loadDatabase();
  }

  onPageShow(): void {
    const scanned = MrzScanStore.result;
    if (scanned !== null) {
      MrzScanStore.result = null;
      this.docNo = scanned.passportNumber;
      this.dob = scanned.dateOfBirth;
      this.doe = scanned.dateOfExpiry;
      this.errorMessage = '';
      showToast(I18n.t('mrz_scanned'));
    }
  }

  onBackPress(): boolean {
    if (this.showResults) {
      this.exitResults();
      return true;
    }
    return false;
  }

  private async loadDatabase(): Promise<void> {
    const context = getContext(this) as common.UIAbilityContext;
    try {
      const jsonText = await loadRawText(context, 'weak_certs.json');
      const db = WeakCertsDatabase.fromJsonString(jsonText);
      this.db = db;

      const pkdBytes = await loadRawBytes(context, 'pkd_rsa_moduli.bin');
      this.pkdModuliBytes = pkdBytes;
      this.pkdModuliCount = pkdBytes !== null ? PkdModuliDatabase.readCount(pkdBytes) : 0;

      const revokedText = await loadRawText(context, 'pkd_revoked_serials.json');
      this.revokedDb = PkdRevokedDatabase.fromJsonString(revokedText);
    } catch (e) {
      this.revokedDb = null;
      if (this.db === null) {
        let message = I18n.t('unknown_error');
        if (e instanceof Error) {
          message = e.message;
        }
        this.errorMessage = I18n.t1('load_db_failed', message);
        return;
      }
    }
    let suffix = '';
    if (this.pkdModuliCount > 0) {
      suffix += I18n.t1('db_suffix_pkd', this.pkdModuliCount);
    }
    if (this.revokedDb !== null) {
      suffix += I18n.t1('db_suffix_crl', this.revokedDb!.totalEntries);
    }
    const summary = I18n.t3(
      'db_summary',
      this.db!.affectedFingerprints.size,
      this.db!.weakPrimes.length,
      suffix
    );
    this.dbSummary = summary;
    hilog.info(DOMAIN, TAG, 'database loaded: %{public}s', summary);
  }

  private errorText(e: Object): string {
    if (e instanceof Error) {
      return e.message;
    }
    return I18n.t('unknown_error');
  }

  private clearInputs(): void {
    this.docNo = '';
    this.dob = '';
    this.doe = '';
    this.errorMessage = '';
  }

  private exitResults(): void {
    this.showResults = false;
    this.report = null;
    this.rawSodBytes = null;
  }

  private checkDigitSuffix(text: string, isDate: boolean): string {
    const trimmed = text.trim().toUpperCase();
    if (trimmed.length === 0) {
      return '';
    }
    if (isDate) {
      if (!/^\d{6}$/.test(trimmed)) {
        return '';
      }
    } else {
      if (!/^[A-Z0-9<]{1,9}$/.test(trimmed)) {
        return '';
      }
    }
    let padded = trimmed;
    if (!isDate) {
      while (padded.length < 9) {
        padded += '<';
      }
    }
    try {
      const cd = MrzValidator.computeCheckDigit(padded);
      return 'CD: ' + cd;
    } catch (e) {
      return '';
    }
  }

  private localizeDateLabel(label: string): string {
    return label === 'DOB' ? I18n.t('label_dob') : I18n.t('label_expiry');
  }

  private localizeValidation(message: string): string {
    if (message === 'Enter passport number') {
      return I18n.t('err_enter_passport');
    }
    if (message === 'Use up to 9 letters/digits (A-Z, 0-9)') {
      return I18n.t('err_passport_format');
    }
    if (message === 'Enter DOB (YYMMDD)') {
      return I18n.t('err_enter_dob');
    }
    if (message === 'Enter Expiry (YYMMDD)') {
      return I18n.t('err_enter_expiry');
    }
    if (message === 'DOB must be 6 digits (YYMMDD)') {
      return I18n.t('err_dob_digits');
    }
    if (message === 'Expiry must be 6 digits (YYMMDD)') {
      return I18n.t('err_expiry_digits');
    }
    const monthPrefix = 'Invalid month in ';
    if (message.startsWith(monthPrefix) && message.endsWith(' (01-12)')) {
      const label = message.substring(monthPrefix.length, message.length - ' (01-12)'.length);
      return I18n.t1('err_invalid_month', this.localizeDateLabel(label));
    }
    const dayPrefix = 'Invalid day in ';
    if (message.startsWith(dayPrefix) && message.endsWith(' (01-31)')) {
      const label = message.substring(dayPrefix.length, message.length - ' (01-31)'.length);
      return I18n.t1('err_invalid_day', this.localizeDateLabel(label));
    }
    const calPrefix = 'Invalid calendar date in ';
    if (message.startsWith(calPrefix)) {
      const label = message.substring(calPrefix.length);
      return I18n.t1('err_invalid_calendar', this.localizeDateLabel(label));
    }
    return message;
  }

  private localizeNfcStatus(status: string): string {
    if (status === 'Establishing secure session (PACE/BAC)...') {
      return I18n.t('nfc_status_session');
    }
    if (status === 'Reading EF.SOD (011D) only...') {
      return I18n.t('nfc_status_reading_sod_only');
    }
    if (status === 'Reading EF.SOD (011D)...') {
      return I18n.t('nfc_status_reading_sod');
    }
    if (status === 'Reading chip public key DG15 (010F)...') {
      return I18n.t('nfc_status_reading_dg15');
    }
    const paPrefix = 'Passive Auth: reading ';
    if (status.startsWith(paPrefix)) {
      return I18n.t1('nfc_status_pa_reading', status.substring(paPrefix.length));
    }
    return status;
  }

  private validateInputs(): string | null {
    const docErr = MrzValidator.validatePassportNumber(this.docNo);
    if (docErr !== null) {
      return this.localizeValidation(docErr);
    }
    const dobErr = MrzValidator.validateMrzDate(this.dob, 'DOB', false);
    if (dobErr !== null) {
      return this.localizeValidation(dobErr);
    }
    const doeErr = MrzValidator.validateMrzDate(this.doe, 'Expiry', true);
    if (doeErr !== null) {
      return this.localizeValidation(doeErr);
    }
    return null;
  }

  private async handleScanNfc(): Promise<void> {
    if (this.isBusy) {
      return;
    }
    this.errorMessage = '';
    if (this.db === null) {
      this.errorMessage = I18n.t('db_still_loading');
      return;
    }
    const validation = this.validateInputs();
    if (validation !== null) {
      this.errorMessage = validation;
      return;
    }
    let accessKey: IcaoAccessKey;
    try {
      accessKey = MrzValidator.buildAccessKey(this.docNo, this.dob, this.doe);
    } catch (e) {
      this.errorMessage = I18n.t1('invalid_mrz_data', this.errorText(e));
      return;
    }

    const context = getContext(this) as common.UIAbilityContext;
    this.isBusy = true;
    this.nfcActive = true;
    this.statusMessage = I18n.t('nfc_checking_availability');

    try {
      const availability = NfcTransport.availability();
      if (availability === NfcAvailability.DISABLED) {
        this.errorMessage = I18n.t('nfc_unavailable_off');
        return;
      }
      if (availability === NfcAvailability.NOT_SUPPORTED) {
        this.errorMessage = I18n.t('nfc_not_supported');
        return;
      }

      this.statusMessage = I18n.t('nfc_hold_phone');
      const transport = await NfcTransport.connect(context, 30000);
      try {
        const reader = new EfSodReader(transport);
        const result: PassportScanResult = await reader.readPassportForCheck(
          accessKey,
          this.checkDg15,
          this.fullPassiveAuth,
          (status: string): void => {
            this.statusMessage = this.localizeNfcStatus(status);
          }
        );
        if (this.clearAfterScan) {
          this.docNo = '';
          this.dob = '';
          this.doe = '';
        }
        this.statusMessage = I18n.t('nfc_running_checks');
        await this.analyzeAndShow(
          result.sodBytes,
          this.db!,
          result.dg15Bytes,
          result.dg15ReadStatus,
          result.dg15ReadError,
          result.dg15HashVerified,
          result.passiveAuthSummary
        );
      } finally {
        transport.finish();
      }
    } catch (e) {
      if (e instanceof NfcCancelledException) {
        this.errorMessage = I18n.t('nfc_cancelled');
      } else if (e instanceof IcaoAccessException &&
        e.reason === IcaoAccessFailure.WRONG_KEY) {
        this.errorMessage = I18n.t('nfc_wrong_key');
      } else if (e instanceof IcaoAccessException) {
        this.errorMessage = I18n.t1('nfc_auth_failed', e.message);
      } else {
        this.errorMessage = I18n.t1('nfc_read_error', this.errorText(e));
      }
    } finally {
      this.isBusy = false;
      this.nfcActive = false;
      this.statusMessage = '';
    }
  }

  private async handleImportFile(): Promise<void> {
    if (this.isBusy) {
      return;
    }
    this.errorMessage = '';
    if (this.db === null) {
      this.errorMessage = I18n.t('db_still_loading');
      return;
    }
    const context = getContext(this) as common.UIAbilityContext;
    this.isBusy = true;
    this.statusMessage = I18n.t('select_file');
    try {
      const picked = await pickDocument(context);
      if (picked === null) {
        return;
      }
      if (picked.bytes.length === 0) {
        this.errorMessage = I18n.t('selected_empty');
        return;
      }
      if (picked.bytes.length > SodParser.MAX_INPUT_BYTES) {
        this.errorMessage = I18n.t2(
          'file_too_large', picked.bytes.length, SodParser.MAX_INPUT_BYTES
        );
        return;
      }
      this.statusMessage = I18n.t('import_parsing');
      await this.analyzeAndShow(picked.bytes, this.db!, null, null, null, null, null);
    } catch (e) {
      this.errorMessage = I18n.t1('import_failed', this.errorText(e));
    } finally {
      this.isBusy = false;
      this.statusMessage = '';
    }
  }

  private async analyzeAndShow(
    inputBytes: Uint8Array,
    db: WeakCertsDatabase,
    dg15Bytes: Uint8Array | null,
    dg15ReadStatus: Dg15Status | null,
    dg15ReadError: string | null,
    dg15HashVerified: boolean | null,
    passiveAuth: PassiveAuthSummary | null
  ): Promise<void> {
    const parsed: SodParseResult = SodParser.parseAuto(inputBytes);
    const options = new AsyncAnalyzeOptions();
    options.pkdModuliBytes = this.pkdModuliBytes;
    options.revokedDb = this.revokedDb;
    options.rawSodBytes = parsed.rawSodBytes;
    options.passiveAuth = passiveAuth;
    options.dg15Bytes = dg15Bytes;
    options.dg15ReadStatus = dg15ReadStatus;
    options.dg15ReadError = dg15ReadError;
    options.dg15HashVerified = dg15HashVerified;
    options.rawSodBytesLength = parsed.rawSodBytes !== null ? parsed.rawSodBytes.length : null;
    options.sourceType = parsed.sourceType;

    const report = await analyzeCertificateAsync(parsed.primaryCertificate, db, options);
    this.rawSodBytes = parsed.rawSodBytes;
    this.report = report;
    this.showResults = true;
    hilog.info(DOMAIN, TAG, 'analysis complete: %{public}s', report.overallStatus.toString());
  }

  private formatDate(dt: Date | null): string {
    if (dt === null) {
      return I18n.t('unknown');
    }
    const y = dt.getUTCFullYear().toString();
    const mo = (dt.getUTCMonth() + 1).toString().padStart(2, '0');
    const d = dt.getUTCDate().toString().padStart(2, '0');
    const h = dt.getUTCHours().toString().padStart(2, '0');
    const mi = dt.getUTCMinutes().toString().padStart(2, '0');
    return y + '-' + mo + '-' + d + ' ' + h + ':' + mi + ' UTC';
  }

  private async handleCopyPem(cert: DsCertificateInfo): Promise<void> {
    try {
      await copyText(cert.pem);
      showToast(I18n.t('copied_pem'));
    } catch (e) {
      showToast(I18n.t1('copy_failed', this.errorText(e)));
    }
  }

  private async handleCopyDg15Pem(pem: string): Promise<void> {
    try {
      await copyText(pem);
      showToast(I18n.t('copied_dg15'));
    } catch (e) {
      showToast(I18n.t1('copy_failed', this.errorText(e)));
    }
  }

  private async handleExport(filename: string, bytes: Uint8Array): Promise<void> {
    const context = getContext(this) as common.UIAbilityContext;
    try {
      const uri = await saveDocument(context, filename, bytes);
      if (uri !== null) {
        showToast(I18n.t1('exported', filename));
      }
    } catch (e) {
      showToast(I18n.t1('export_failed', this.errorText(e)));
    }
  }

  private async handleOpenUrl(url: string): Promise<void> {
    const context = getContext(this) as common.UIAbilityContext;
    await openExternalUrl(context, url);
  }

  private localizeKnownCategory(category: string): string {
    const c = category.toLowerCase();
    if (c === 'fermat') {
      return I18n.t('known_category_fermat');
    }
    if (c === 'gcd') {
      return I18n.t('known_category_gcd');
    }
    if (c === 'roca') {
      return I18n.t('known_category_roca');
    }
    return category.toUpperCase();
  }

  private localizedRiskSummary(report: CertificateCheckReport): string {
    const reasons: string[] = [];
    if (report.knownList.matched) {
      reasons.push(I18n.t('risk_reason_known'));
    }
    if (report.revocation.revoked) {
      reasons.push(I18n.t('risk_reason_revoked'));
    }
    if (report.fermat.vulnerable) {
      reasons.push(I18n.t('risk_reason_fermat'));
    }
    if (report.gcd.vulnerable) {
      reasons.push(I18n.t('risk_reason_gcd'));
    }
    if (report.passiveAuth !== null && !report.passiveAuth.isValid) {
      reasons.push(I18n.t1(
        'risk_reason_pa',
        report.passiveAuth.failure !== null
          ? report.passiveAuth.failure : I18n.t('risk_reason_pa_integrity')
      ));
    }
    if (report.dg15Check !== null && report.dg15Check.hashVerified === false) {
      reasons.push(I18n.t('risk_reason_dg15_hash'));
    }
    if (report.dg15Check !== null &&
      ((report.dg15Check.fermat !== null && report.dg15Check.fermat.vulnerable) ||
        (report.dg15Check.gcd !== null && report.dg15Check.gcd.vulnerable))) {
      reasons.push(I18n.t('risk_reason_dg15_weak'));
    }
    if (reasons.length === 0) {
      return I18n.t('risk_summary_none');
    }
    return I18n.t1('risk_detected', reasons.join(I18n.t('list_separator')));
  }

  private knownListDetail(): string {
    const r = this.report;
    if (r === null || !r.knownList.matched) {
      return I18n.t('known_not_matched');
    }
    const category = r.knownList.matchedEntry !== null
      ? this.localizeKnownCategory(r.knownList.matchedEntry.category)
      : I18n.t('known_category_known');
    let by = '';
    if (r.knownList.matchedByFingerprint) {
      by = I18n.t('known_matched_by_fp');
    }
    if (r.knownList.matchedByIssuerAndSerial) {
      by = by.length > 0
        ? by + ' & ' + I18n.t('known_matched_by_issuer')
        : I18n.t('known_matched_by_issuer');
    }
    return I18n.t2('known_matched', category, by);
  }

  private revocationDetail(): string {
    const r = this.report;
    if (r === null) {
      return '';
    }
    if (!r.revocation.revoked) {
      return I18n.t1('crl_not_found', r.revocation.totalRevokedEntries);
    }
    const dateSuffix = r.revocation.revocationDate !== null &&
      r.revocation.revocationDate!.length > 0
      ? I18n.t1('crl_date_suffix', r.revocation.revocationDate!)
      : '';
    return I18n.t1('crl_revoked', dateSuffix);
  }

  private fermatDetail(): string {
    const r = this.report;
    if (r === null) {
      return '';
    }
    if (!r.fermat.applicable) {
      return I18n.t1('not_applicable', r.certificate.publicKeyAlgorithm);
    }
    return r.fermat.vulnerable
      ? I18n.t2('fermat_vulnerable', r.fermat.iterations, r.fermat.elapsedMs)
      : I18n.t2('fermat_negative', r.fermat.iterations, r.fermat.elapsedMs);
  }

  private gcdDetail(): string {
    const r = this.report;
    if (r === null) {
      return '';
    }
    if (!r.gcd.applicable) {
      return I18n.t1('not_applicable', r.certificate.publicKeyAlgorithm);
    }
    if (r.gcd.vulnerable) {
      return I18n.t1('gcd_vulnerable', r.gcd.elapsedMs);
    }
    if (r.gcd.pkdModuliChecked > 0) {
      return I18n.t3(
        'gcd_negative_pkd',
        r.gcd.primesChecked,
        r.gcd.pkdModuliChecked,
        r.gcd.elapsedMs
      );
    }
    return I18n.t2('gcd_negative', r.gcd.primesChecked, r.gcd.elapsedMs);
  }

  private passiveSigDetail(): string {
    const r = this.report;
    if (r === null || r.passiveAuth === null) {
      return '';
    }
    if (r.passiveAuth.cmsSignatureValid) {
      return I18n.t('pa_sig_valid');
    }
    return I18n.t1(
      'pa_sig_invalid',
      r.passiveAuth.failure !== null ? r.passiveAuth.failure : I18n.t('pa_sig_failed')
    );
  }

  private dataGroupHashDetail(): string {
    const r = this.report;
    if (r === null || r.passiveAuth === null) {
      return '';
    }
    if (r.passiveAuth.isValid) {
      return I18n.t3(
        'dg_hash_valid',
        r.passiveAuth.verifiedGroups.length,
        r.passiveAuth.expectedGroups.length,
        r.passiveAuth.verifiedGroups.join(', ')
      );
    }
    const base = r.passiveAuth.failure !== null
      ? r.passiveAuth.failure : I18n.t('dg_hash_incomplete');
    return base + I18n.t2(
      'dg_hash_verified_suffix',
      r.passiveAuth.verifiedGroups.length,
      r.passiveAuth.expectedGroups.length
    );
  }

  private dg15FermatDetail(): string {
    const r = this.report;
    if (r === null || r.dg15Check === null || r.dg15Check.fermat === null) {
      return '';
    }
    const f = r.dg15Check.fermat;
    return f.vulnerable
      ? I18n.t1('dg15_fermat_vuln', f.iterations)
      : I18n.t2('dg15_fermat_neg', f.iterations, f.elapsedMs);
  }

  private dg15GcdDetail(): string {
    const r = this.report;
    if (r === null || r.dg15Check === null || r.dg15Check.gcd === null) {
      return '';
    }
    const g = r.dg15Check.gcd;
    if (g.vulnerable) {
      return I18n.t('dg15_gcd_vuln');
    }
    return I18n.t3('dg15_gcd_neg', g.primesChecked, g.pkdModuliChecked, g.elapsedMs);
  }

  @Builder
  InfoCard() {
    Column() {
      Text(I18n.t('info_offline_base') + ' ' + (this.fullPassiveAuth
        ? I18n.t('info_full_pa')
        : (this.checkDg15 ? I18n.t('info_dg15') : I18n.t('info_default'))))
        .fontSize(13)
        .fontColor('#1A56DB')
        .lineHeight(18)
    }
    .width('100%')
    .padding(12)
    .backgroundColor('#E8F0FE')
    .borderRadius(10)
  }

  @Builder
  ToggleRow(title: string, subtitle: string, isOn: boolean, onChange: (v: boolean) => void) {
    Row() {
      Column() {
        Text(title).fontSize(15).fontColor('#202124')
        if (subtitle.length > 0) {
          Text(subtitle).fontSize(12).fontColor('#5F6368').margin({ top: 2 }).lineHeight(16)
        }
      }
      .layoutWeight(1)
      .alignItems(HorizontalAlign.Start)
      Toggle({ type: ToggleType.Switch, isOn: isOn })
        .onChange((v: boolean): void => {
          onChange(v);
        })
    }
    .width('100%')
    .padding({ top: 6, bottom: 6 })
    .alignItems(VerticalAlign.Center)
  }

  @Builder
  CheckRow(label: string, state: number, detail: string) {
    Row() {
      Text(state === 1 ? '✗' : (state === 0 ? '✓' : 'i'))
        .fontSize(18)
        .fontWeight(FontWeight.Bold)
        .fontColor(state === 1 ? '#D32F2F' : (state === 0 ? '#2E7D32' : '#546E7A'))
        .width(24)
      Column() {
        Text(label).fontSize(14).fontWeight(FontWeight.Medium).fontColor('#202124')
        Text(detail).fontSize(12).fontColor('#5F6368').margin({ top: 2 }).lineHeight(16)
      }
      .layoutWeight(1)
      .alignItems(HorizontalAlign.Start)
    }
    .width('100%')
    .alignItems(VerticalAlign.Top)
    .padding({ top: 6, bottom: 6 })
  }

  @Builder
  DetailField(label: string, value: string, monospace: boolean) {
    Column() {
      Text(label).fontSize(11).fontColor('#5F6368')
      Text(value)
        .fontSize(13)
        .fontColor('#202124')
        .fontFamily(monospace ? 'monospace' : 'HarmonyHeiTi')
        .margin({ top: 2 })
        .copyOption(CopyOptions.LocalDevice)
    }
    .width('100%')
    .alignItems(HorizontalAlign.Start)
    .margin({ bottom: 10 })
  }

  @Builder
  VulnerabilityChecksContent() {
    if (this.report !== null) {
      this.CheckRow(
        I18n.t('known_list_label'),
        this.report.knownList.matched ? 1 : 0,
        this.knownListDetail()
      )
      if (this.report.revocation.checked) {
        Divider().color('#E0E3E7').margin({ top: 4, bottom: 4 })
        this.CheckRow(
          I18n.t('crl_label'),
          this.report.revocation.revoked ? 1 : 0,
          this.revocationDetail()
        )
      }
      Divider().color('#E0E3E7').margin({ top: 4, bottom: 4 })
      this.CheckRow(
        I18n.t('fermat_label'),
        !this.report.fermat.applicable ? 2 : (this.report.fermat.vulnerable ? 1 : 0),
        this.fermatDetail()
      )
      Divider().color('#E0E3E7').margin({ top: 4, bottom: 4 })
      this.CheckRow(
        I18n.t('gcd_label'),
        !this.report.gcd.applicable ? 2 : (this.report.gcd.vulnerable ? 1 : 0),
        this.gcdDetail()
      )
    }
  }

  @Builder
  PassiveAuthContent() {
    if (this.report !== null && this.report.passiveAuth !== null) {
      this.CheckRow(
        I18n.t('pa_sig_label'),
        this.report.passiveAuth.cmsSignatureValid ? 0 : 1,
        this.passiveSigDetail()
      )
      if (this.report.passiveAuth.fullPassiveAuthPerformed) {
        Divider().color('#E0E3E7').margin({ top: 4, bottom: 4 })
        this.CheckRow(
          I18n.t('dg_hash_label'),
          this.report.passiveAuth.isValid ? 0 : 1,
          this.dataGroupHashDetail()
        )
      }
    }
  }

  @Builder
  Dg15Content() {
    if (this.report !== null && this.report.dg15Check !== null) {
      if (this.report.dg15Check.status === Dg15Status.ABSENT) {
        Text(I18n.t('dg15_absent'))
          .fontSize(13).fontColor('#5F6368')
      } else if (this.report.dg15Check.status === Dg15Status.READ_ERROR) {
        Text(I18n.t1(
          'dg15_read_error',
          this.report.dg15Check.errorMessage !== null
            ? this.report.dg15Check.errorMessage : I18n.t('dg15_nfc_error')
        ))
          .fontSize(13).fontColor('#D32F2F')
      } else if (this.report.dg15Check.status === Dg15Status.MALFORMED) {
        Text(I18n.t1(
          'dg15_malformed',
          this.report.dg15Check.errorMessage !== null
            ? this.report.dg15Check.errorMessage : I18n.t('dg15_invalid_asn1')
        ))
          .fontSize(13).fontColor('#D32F2F')
      } else if (this.report.dg15Check.keyInfo !== null) {
        this.DetailField(
          I18n.t('dg15_key_label'),
          this.report.dg15Check.keyInfo.keyBitLength !== null
            ? this.report.dg15Check.keyInfo.algorithm + ' ' +
              this.report.dg15Check.keyInfo.keyBitLength + '-bit'
            : this.report.dg15Check.keyInfo.algorithm,
          false
        )
        if (this.report.dg15Check.hashVerified !== null) {
          this.CheckRow(
            I18n.t('dg15_hash_label'),
            this.report.dg15Check.hashVerified ? 0 : 1,
            this.report.dg15Check.hashVerified
              ? I18n.t('dg15_hash_valid')
              : I18n.t('dg15_hash_mismatch')
          )
          Divider().color('#E0E3E7').margin({ top: 4, bottom: 4 })
        }
        if (this.report.dg15Check.fermat !== null) {
          this.CheckRow(
            I18n.t('dg15_fermat_label'),
            this.report.dg15Check.fermat.vulnerable ? 1 : 0,
            this.dg15FermatDetail()
          )
        }
        if (this.report.dg15Check.gcd !== null) {
          Divider().color('#E0E3E7').margin({ top: 4, bottom: 4 })
          this.CheckRow(
            I18n.t('dg15_gcd_label'),
            this.report.dg15Check.gcd.vulnerable ? 1 : 0,
            this.dg15GcdDetail()
          )
        }
        Button(I18n.t('copy_chip_pem'))
          .width('100%')
          .height(40)
          .fontSize(14)
          .fontColor('#1A56DB')
          .backgroundColor('#FFFFFF')
          .border({ width: 1, color: '#1A56DB' })
          .margin({ top: 10 })
          .onClick((): void => {
            if (this.report !== null && this.report.dg15Check !== null &&
              this.report.dg15Check.keyInfo !== null) {
              this.handleCopyDg15Pem(this.report.dg15Check.keyInfo.pem);
            }
          })
      }
    }
  }

  @Builder
  CrlContent() {
    if (this.report !== null) {
      if (this.report.crl.malformedExtension) {
        Text(I18n.t('crl_malformed'))
          .fontSize(12).fontColor('#B45309').margin({ bottom: 8 })
      }
      if (this.report.crl.urls.length === 0 && !this.report.crl.malformedExtension) {
        Text(I18n.t('crl_no_urls')).fontSize(13).fontColor('#5F6368')
      } else {
        ForEach(this.report.crl.urls, (url: string): void => {
          Text(url)
            .fontSize(12)
            .fontColor('#202124')
            .fontFamily('monospace')
            .copyOption(CopyOptions.LocalDevice)
            .margin({ bottom: 4 })
        }, (url: string): string => url)
      }
      if (this.report.crl.hasMisconfiguredChnCrl) {
        Column() {
          Text(I18n.t('crl_misconfigured'))
            .fontSize(13).fontWeight(FontWeight.Medium).fontColor('#B45309')
          Text(I18n.t1('crl_valid_urls', VALID_CHINA_ICAO_CRL_URLS.join('\n')))
            .fontSize(12).fontColor('#B45309').fontFamily('monospace').margin({ top: 6 })
        }
        .width('100%')
        .padding(10)
        .backgroundColor('#FFF8E1')
        .borderRadius(8)
        .border({ width: 1, color: '#F9A825' })
        .alignItems(HorizontalAlign.Start)
        .margin({ top: 8 })
      }
    }
  }

  @Builder
  CertificateContent() {
    if (this.report !== null) {
      this.DetailField(I18n.t('cert_subject'), this.report.certificate.subject, false)
      this.DetailField(I18n.t('cert_issuer'), this.report.certificate.issuer, false)
      this.DetailField(I18n.t('cert_serial'), this.report.certificate.serialNumberHex, true)
      this.DetailField(I18n.t('cert_fingerprint'),
        this.report.certificate.sha256FingerprintColon, true)
      this.DetailField(
        I18n.t('cert_pubkey'),
        this.report.certificate.keyBitLength !== null
          ? this.report.certificate.publicKeyAlgorithm + ' ' +
            this.report.certificate.keyBitLength + '-bit'
          : this.report.certificate.publicKeyAlgorithm,
        false
      )
      this.DetailField(
        I18n.t('cert_validity'),
        this.formatDate(this.report.certificate.notBefore) + '  →  ' +
          this.formatDate(this.report.certificate.notAfter),
        false
      )
    }
  }

  @Builder
  ResultsView() {
    if (this.report !== null) {
      Scroll() {
        Column() {
          // Overall status badge
          Row() {
            Text(this.report.overallStatus === CheckOverallStatus.VULNERABLE ? '✗'
              : (this.report.overallStatus === CheckOverallStatus.SAFE ? '✓' : 'i'))
              .fontSize(32)
              .fontWeight(FontWeight.Bold)
              .fontColor(this.report.overallStatus === CheckOverallStatus.VULNERABLE
                ? '#B71C1C' : (this.report.overallStatus === CheckOverallStatus.SAFE
                  ? '#1B5E20' : '#37474F'))
              .width(44)
            Column() {
              Text(this.report.overallStatus === CheckOverallStatus.VULNERABLE
                ? I18n.t('overall_vulnerable')
                : (this.report.overallStatus === CheckOverallStatus.SAFE
                  ? I18n.t('overall_safe') : I18n.t('overall_inconclusive')))
                .fontSize(20).fontWeight(FontWeight.Bold)
                .fontColor(this.report.overallStatus === CheckOverallStatus.VULNERABLE
                  ? '#B71C1C' : (this.report.overallStatus === CheckOverallStatus.SAFE
                    ? '#1B5E20' : '#37474F'))
              Text(this.report.overallStatus === CheckOverallStatus.INCONCLUSIVE
                ? (!this.report.fermat.applicable || !this.report.gcd.applicable
                  ? I18n.t1(
                    'status_inconclusive_not_weak', this.report.certificate.publicKeyAlgorithm
                  )
                  : I18n.t1(
                    'status_inconclusive_dg15',
                    this.report.dg15Check !== null && this.report.dg15Check.errorMessage !== null
                      ? this.report.dg15Check.errorMessage : I18n.t('dg15_read_parse_error')
                  ))
                : this.localizedRiskSummary(this.report))
                .fontSize(12)
                .fontColor(this.report.overallStatus === CheckOverallStatus.VULNERABLE
                  ? '#B71C1C' : (this.report.overallStatus === CheckOverallStatus.SAFE
                    ? '#1B5E20' : '#37474F'))
                .margin({ top: 4 })
                .lineHeight(16)
            }
            .layoutWeight(1)
            .alignItems(HorizontalAlign.Start)
          }
          .width('100%')
          .padding(16)
          .backgroundColor(this.report.overallStatus === CheckOverallStatus.VULNERABLE
            ? '#FFEBEE' : (this.report.overallStatus === CheckOverallStatus.SAFE
              ? '#E8F5E9' : '#ECEFF1'))
          .borderRadius(12)
          .border({
            width: 1.5,
            color: this.report.overallStatus === CheckOverallStatus.VULNERABLE
              ? '#EF5350' : (this.report.overallStatus === CheckOverallStatus.SAFE
                ? '#66BB6A' : '#90A4AE')
          })
          .alignItems(VerticalAlign.Center)

          if ((this.report.fermat.vulnerable || this.report.gcd.vulnerable) &&
            !this.report.knownList.matched &&
            !(this.report.revocation.checked && this.report.revocation.revoked) ||
            (this.report.dg15Check !== null &&
              ((this.report.dg15Check.fermat !== null &&
                this.report.dg15Check.fermat.vulnerable) ||
                (this.report.dg15Check.gcd !== null &&
                  this.report.dg15Check.gcd.vulnerable)))) {
            Column() {
              Text(I18n.t('responsible_title'))
                .fontSize(15).fontWeight(FontWeight.Bold).fontColor('#7F4F00')
              Text(I18n.t('responsible_body'))
                .fontSize(12).fontColor('#7F4F00').margin({ top: 6 }).lineHeight(17)
              Button(I18n.t('find_cert'))
                .height(36).fontSize(13).fontColor('#1A56DB').backgroundColor('#FFFFFF')
                .border({ width: 1, color: '#1A56DB' }).margin({ top: 8 })
                .onClick((): void => {
                  this.handleOpenUrl(FIRST_URL);
                })
            }
            .width('100%')
            .padding(14)
            .backgroundColor('#FFF8E1')
            .borderRadius(12)
            .border({ width: 1, color: '#F9A825' })
            .alignItems(HorizontalAlign.Start)
            .margin({ top: 12 })
          }

          // Vulnerability checks
          Column() {
            Text(I18n.t('vuln_checks_title'))
              .fontSize(16).fontWeight(FontWeight.Bold).fontColor('#202124').margin({ bottom: 8 })
            this.VulnerabilityChecksContent()
          }
          .width('100%').padding(14).backgroundColor('#FFFFFF').borderRadius(12)
          .border({ width: 1, color: '#E0E3E7' }).alignItems(HorizontalAlign.Start)
          .margin({ top: 12 })

          if (this.report.passiveAuth !== null) {
            Column() {
              Text(I18n.t('passive_title'))
                .fontSize(16).fontWeight(FontWeight.Bold).fontColor('#202124').margin({ bottom: 8 })
              this.PassiveAuthContent()
            }
            .width('100%').padding(14).backgroundColor('#FFFFFF').borderRadius(12)
            .border({ width: 1, color: '#E0E3E7' }).alignItems(HorizontalAlign.Start)
            .margin({ top: 12 })
          }

          if (this.report.dg15Check !== null) {
            Column() {
              Text(I18n.t('dg15_title'))
                .fontSize(16).fontWeight(FontWeight.Bold).fontColor('#202124').margin({ bottom: 8 })
              this.Dg15Content()
            }
            .width('100%').padding(14).backgroundColor('#FFFFFF').borderRadius(12)
            .border({ width: 1, color: '#E0E3E7' }).alignItems(HorizontalAlign.Start)
            .margin({ top: 12 })
          }

          // CRL Distribution Points
          Column() {
            Text(I18n.t('crl_title'))
              .fontSize(16).fontWeight(FontWeight.Bold).fontColor('#202124').margin({ bottom: 8 })
            this.CrlContent()
          }
          .width('100%').padding(14).backgroundColor('#FFFFFF').borderRadius(12)
          .border({ width: 1, color: '#E0E3E7' }).alignItems(HorizontalAlign.Start)
          .margin({ top: 12 })

          // Certificate details
          Column() {
            Text(I18n.t1('cert_title', this.report.sourceType))
              .fontSize(16).fontWeight(FontWeight.Bold).fontColor('#202124').margin({ bottom: 8 })
            this.CertificateContent()
          }
          .width('100%').padding(14).backgroundColor('#FFFFFF').borderRadius(12)
          .border({ width: 1, color: '#E0E3E7' }).alignItems(HorizontalAlign.Start)
          .margin({ top: 12 })

          // Actions
          Button(I18n.t('copy_ds_pem'))
            .width('100%').height(44).fontSize(14).fontColor('#1A56DB')
            .backgroundColor('#FFFFFF').border({ width: 1, color: '#1A56DB' })
            .margin({ top: 16 })
            .onClick((): void => {
              if (this.report !== null) {
                this.handleCopyPem(this.report.certificate);
              }
            })
          Button(I18n.t('verify_badkeys'))
            .width('100%').height(36).fontSize(12).fontColor('#1A56DB')
            .backgroundColor('#FFFFFF')
            .onClick((): void => {
              this.handleOpenUrl(BADKEYS_URL);
            })
          if (this.rawSodBytes !== null) {
            Button(I18n.t1('export_sod', this.rawSodBytes!.length))
              .width('100%').height(44).fontSize(14).fontColor('#1A56DB')
              .backgroundColor('#FFFFFF').border({ width: 1, color: '#1A56DB' })
              .margin({ top: 8 })
              .onClick((): void => {
                if (this.rawSodBytes !== null && this.report !== null) {
                  this.handleExport(
                    'EF_SOD_' + this.report.certificate.serialNumberHex + '.sod',
                    this.rawSodBytes!
                  );
                }
              })
          }
          Button(I18n.t('export_pem'))
            .width('100%').height(44).fontSize(14).fontColor('#1A56DB')
            .backgroundColor('#FFFFFF').border({ width: 1, color: '#1A56DB' })
            .margin({ top: 8 })
            .onClick((): void => {
              if (this.report !== null) {
                this.handleExport(
                  'DS_' + this.report.certificate.serialNumberHex + '.pem',
                  utf8Encode(this.report.certificate.pem)
                );
              }
            })
          Button(I18n.t('scan_again'))
            .width('100%').height(48).fontSize(16).fontColor('#FFFFFF')
            .backgroundColor('#1A56DB').margin({ top: 12, bottom: 24 })
            .onClick((): void => {
              this.exitResults();
            })
        }
        .width('100%')
        .padding({ left: 16, right: 16, top: 12 })
      }
      .width('100%')
      .layoutWeight(1)
      .backgroundColor('#F2F4F7')
    }
  }

  build() {
    Column() {
      // Top bar
      Row() {
        Text(I18n.t('app_title'))
          .fontSize(22).fontWeight(FontWeight.Bold).fontColor('#202124').layoutWeight(1)
        Button(I18n.t('help'))
          .height(34).fontSize(13).fontColor('#1A56DB').backgroundColor('#E8F0FE')
          .onClick((): void => {
            router.pushUrl({ url: 'pages/Help' });
          })
        if (!this.showResults) {
          Button(I18n.t('clear'))
            .height(34).fontSize(13).fontColor('#1A56DB').backgroundColor('#E8F0FE')
            .margin({ left: 8 })
            .enabled(!this.isBusy)
            .onClick((): void => {
              this.clearInputs();
            })
        }
      }
      .width('100%')
      .height(56)
      .padding({ left: 16, right: 16 })
      .backgroundColor('#FFFFFF')
      .alignItems(VerticalAlign.Center)

      if (this.showResults && this.report !== null) {
        this.ResultsView()
      } else {
        Scroll() {
          Column() {
            this.InfoCard()

            Row() {
              Column() {
                Text(I18n.t('mrz_section_title'))
                  .fontSize(17).fontWeight(FontWeight.Bold).fontColor('#202124')
                Text(I18n.t('mrz_section_subtitle'))
                  .fontSize(12).fontColor('#5F6368').margin({ top: 2 })
              }
              .layoutWeight(1)
              .alignItems(HorizontalAlign.Start)
              Button(I18n.t('scan_mrz'))
                .height(36).fontSize(13).fontColor('#1A56DB').backgroundColor('#E8F0FE')
                .enabled(!this.isBusy)
                .onClick((): void => {
                  this.handleScanMrzCamera();
                })
            }
            .width('100%')
            .margin({ top: 16, bottom: 10 })
            .alignItems(VerticalAlign.Center)

            Column() {
              Text(I18n.t('passport_number')).fontSize(12).fontColor('#5F6368').margin({ bottom: 4 })
              Row() {
                TextInput({ text: this.docNo, placeholder: I18n.t('passport_placeholder') })
                  .maxLength(9).layoutWeight(1).height(44).fontSize(15)
                  .backgroundColor('#F5F6F8').borderRadius(8)
                  .onChange((v: string): void => {
                    this.docNo = v.replace(/[^a-zA-Z0-9<]/g, '').toUpperCase().substring(0, 9);
                  })
                if (this.checkDigitSuffix(this.docNo, false).length > 0) {
                  Text(this.checkDigitSuffix(this.docNo, false))
                    .fontSize(12).fontColor('#1A56DB').width(52).textAlign(TextAlign.End)
                }
              }.width('100%').alignItems(VerticalAlign.Center)
            }
            .width('100%').alignItems(HorizontalAlign.Start)
            Row() {
              Column() {
                Text(I18n.t('dob_label')).fontSize(12).fontColor('#5F6368').margin({ bottom: 4 })
                Row() {
                  TextInput({ text: this.dob, placeholder: I18n.t('date_placeholder') })
                    .type(InputType.Number).maxLength(6).layoutWeight(1).height(44)
                    .fontSize(15).backgroundColor('#F5F6F8').borderRadius(8)
                    .onChange((v: string): void => {
                      this.dob = v.replace(/[^0-9]/g, '').substring(0, 6);
                    })
                  if (this.checkDigitSuffix(this.dob, true).length > 0) {
                    Text(this.checkDigitSuffix(this.dob, true))
                      .fontSize(12).fontColor('#1A56DB').width(52).textAlign(TextAlign.End)
                  }
                }.width('100%').alignItems(VerticalAlign.Center)
              }
              .layoutWeight(1).alignItems(HorizontalAlign.Start)

              Column() {
                Text(I18n.t('expiry_label')).fontSize(12).fontColor('#5F6368').margin({ bottom: 4 })
                Row() {
                  TextInput({ text: this.doe, placeholder: I18n.t('date_placeholder') })
                    .type(InputType.Number).maxLength(6).layoutWeight(1).height(44)
                    .fontSize(15).backgroundColor('#F5F6F8').borderRadius(8)
                    .onChange((v: string): void => {
                      this.doe = v.replace(/[^0-9]/g, '').substring(0, 6);
                    })
                  if (this.checkDigitSuffix(this.doe, true).length > 0) {
                    Text(this.checkDigitSuffix(this.doe, true))
                      .fontSize(12).fontColor('#1A56DB').width(52).textAlign(TextAlign.End)
                  }
                }.width('100%').alignItems(VerticalAlign.Center)
              }
              .layoutWeight(1).alignItems(HorizontalAlign.Start).margin({ left: 12 })
            }
            .width('100%').margin({ top: 10 })

            this.ToggleRow(
              I18n.t('toggle_clear'),
              '',
              this.clearAfterScan,
              (v: boolean): void => {
                this.clearAfterScan = v;
              }
            )
            this.ToggleRow(
              I18n.t('toggle_dg15'),
              I18n.t('toggle_dg15_sub'),
              this.checkDg15,
              (v: boolean): void => {
                this.checkDg15 = v;
              }
            )
            this.ToggleRow(
              I18n.t('toggle_full_pa'),
              I18n.t('toggle_full_pa_sub'),
              this.fullPassiveAuth,
              (v: boolean): void => {
                this.fullPassiveAuth = v;
              }
            )

            if (this.errorMessage.length > 0) {
              Row() {
                Text('⚠').fontSize(18).fontColor('#B71C1C').width(26)
                Text(this.errorMessage).fontSize(13).fontColor('#B71C1C').layoutWeight(1).lineHeight(18)
              }
              .width('100%').padding(12).backgroundColor('#FFEBEE').borderRadius(10)
              .alignItems(VerticalAlign.Top).margin({ top: 8 })
            }

            if (this.isBusy && this.statusMessage.length > 0) {
              Column() {
                LoadingProgress().width(36).height(36).color('#1A56DB')
                Text(this.statusMessage)
                  .fontSize(14).fontColor('#202124').textAlign(TextAlign.Center).margin({ top: 10 })
                if (this.nfcActive) {
                  Button(I18n.t('cancel_nfc'))
                    .height(34).fontSize(13).fontColor('#1A56DB').backgroundColor('#FFFFFF')
                    .margin({ top: 8 })
                    .onClick((): void => {
                      NfcTransport.cancel();
                    })
                }
              }
              .width('100%').padding(14).backgroundColor('#FFFFFF').borderRadius(12)
              .border({ width: 1, color: '#E0E3E7' }).margin({ top: 12 })
              .alignItems(HorizontalAlign.Center)
            }

            Button(I18n.t('scan_nfc'))
              .width('100%').height(50).fontSize(16).fontColor('#FFFFFF')
              .backgroundColor('#1A56DB').margin({ top: 16 })
              .enabled(!this.isBusy)
              .onClick((): void => {
                this.handleScanNfc();
              })

            Button(I18n.t('import_file'))
              .width('100%').height(48).fontSize(15).fontColor('#1A56DB')
              .backgroundColor('#FFFFFF').border({ width: 1, color: '#1A56DB' })
              .margin({ top: 12 })
              .enabled(!this.isBusy)
              .onClick((): void => {
                this.handleImportFile();
              })

            Text(this.dbSummary)
              .fontSize(12).fontColor('#5F6368').textAlign(TextAlign.Center)
              .margin({ top: 18, bottom: 24 })
          }
          .width('100%')
          .padding({ left: 16, right: 16, top: 12 })
        }
        .width('100%')
        .layoutWeight(1)
        .backgroundColor('#F2F4F7')
      }
    }
    .width('100%')
    .height('100%')
    .backgroundColor('#F2F4F7')
  }

  private async handleScanMrzCamera(): Promise<void> {
    if (this.isBusy) {
      return;
    }
    this.errorMessage = '';
    MrzScanStore.result = null;
    try {
      await router.pushUrl({ url: 'pages/CameraScan' });
    } catch (e) {
      this.errorMessage = I18n.t1('unable_open_camera', this.errorText(e));
    }
  }
}

