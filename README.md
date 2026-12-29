# 证芯安检（PassportChecker HarmonyOS 移植版）

本项目是开源项目 [PassportChecker](https://github.com/cyyself/PassportChecker)（Flutter）的 HarmonyOS ArkTS 移植版，用于离线检查电子护照及中国港澳台通行证芯片中 `EF.SOD` 的文档签名 RSA 公钥是否存在已知弱密钥风险。

## 主要特性

- **100% 离线**：不申请网络权限，不上传任何数据；加密、证书解析和弱密钥检查均在设备本地完成。
- **NFC 读取**：支持 ICAO 9303 电子护照及中国卡式通行证（往来港澳/台湾通行证），支持 BAC/PACE 安全会话；默认仅读取 `EF.SOD`，可选检查 DG15 或执行完整被动认证。
- **机读码识别**：支持手动输入和相机扫描；相机识别优先使用华为 **Core Vision Kit** 端侧文字识别，未识别出有效机读码时回退到本地 OCR-B 识别方案。拍摄图像仅在内存中处理，不保存、不上传。
- **多语言**：跟随系统语言自动切换简体中文、繁体中文和英文。

## 构建

使用 DevEco Studio 打开项目并配置自己的签名证书后构建，或使用 DevEco Studio 自带的 `hvigorw` 执行 `assembleHap`。

弱密钥数据库位于 `entry/src/main/resources/rawfile/weak_certs.json`，数据来源于 [hannob/passportcerts](https://github.com/hannob/passportcerts)；如需更新，可使用 `scripts/generate_weak_certs.py` 从公开的 `.crt` 证书重新生成。

## 许可证与致谢

本项目基于 [cyyself/PassportChecker](https://github.com/cyyself/PassportChecker)，遵循 MIT License，详见 [LICENSE](LICENSE)。

Copyright (c) 2026 PassportChecker Contributors
