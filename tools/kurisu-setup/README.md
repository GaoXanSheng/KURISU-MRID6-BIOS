# kurisu-setup

基于 Rust (`uefi-rs` + `ab_glyph`) 开发的自定义 UEFI BIOS Setup 图形设置界面。它以独立 `EFI_FV_FILETYPE_APPLICATION` FFS 放在 **FV04**，不替换 FV1 的原厂 `SetupUtilityApp`；`FrontPageDxe` 的 Setup GUID 被 patch 到本程序，原厂 app 保留作 `F9` 回退。在保留全部原厂 DXE/SMM 后端驱动的同时实现：**自由菜单重分类、隐藏项一键显隐、自定义 TTF 抗锯齿中文字库、自定义中文翻译词典、以及一键回退原厂 Insyde Setup**。

## 专属 FFS 清单

| 用途 | FFS 类型 | Section | 固定 GUID |
|---|---|---|---|
| Setup 主程序（FV04，FrontPage 指向它） | `APPLICATION (0x09)` | `PE32 + UI + VERSION` | `7A1F4B20-9C3E-4D51-A826-10C9E3B74D20` |
| 自定义 TTF/OTF 字库（可选） | `FREEFORM (0x02)` | `RAW (0x19)` | `7A1F4B20-9C3E-4D51-A826-10C9E3B74D01` |
| 中文翻译与分类覆盖表（可选） | `FREEFORM (0x02)` | `RAW (0x19)` | `7A1F4B20-9C3E-4D51-A826-10C9E3B74D02` |
| 牧濑红莉栖背景壁纸 PNG（可选） | `FREEFORM (0x02)` | `RAW (0x19)` | `7A1F4B20-9C3E-4D51-A826-10C9E3B74D03` |

> 未注入外部 TTF 时自动降级内置 8x16 ASCII 点阵字库；GOP 不可用时自动降级 `ConOut` 文本输出。

## 核心能力（M1–M3）

- **HII / IFR 引擎**（`kurisu_setup_core` 库，支持 host 端 `cargo test`）：
  - `src/hii_pkg.rs`：解析标准 `EFI_HII_PACKAGE_LIST` 与多语言 `EFI_HII_PACKAGE_STRINGS`，自动过滤 UEFI 宽/窄字符控制码。
  - `src/ifr.rs`：解析 `FORM_SET`、`FORM`、`VARSTORE`/`VARSTORE_EFI`、`ONE_OF`、`CHECKBOX`、`NUMERIC`、`SUBTITLE`、`TEXT`、`REF`、`STRING`，追踪 `SUPPRESS_IF`/`GRAY_OUT_IF`/`DISABLE_IF` 作用域而不丢失隐藏项。
  - `src/category.rs` + `src/override_pack.rs`：5 大虚拟分类（`概览` / `性能与 AMD` / `设备与 I/O` / `启动与安全` / `全部原始项`），支持外部 `assets/lang-zh.txt` 覆盖翻译（精确 `FormSetGuid:QuestionId` 与英文原文匹配）与分类重映射。
  - `src/ttf.rs`：纯 Rust `no_std` (`ab_glyph` + `libm`) 抗锯齿 TTF/OTF 光栅化器，带上限 1024 条的 `(char, px)` 字形缓存。
- **UEFI 运行时**：
  - `src/fv_loader.rs`：通过 `EFI_FIRMWARE_VOLUME2_PROTOCOL::ReadSection` 从固件卷加载字库、词典与背景图 `FREEFORM` FFS。
  - `src/boot_types.rs` + `src/boot_uefi.rs`：真实 UEFI 启动引擎——读取 NVRAM `BootOrder` / `Boot####`（解析标准 `EFI_LOAD_OPTION`）并通过 `LoadImage`/`StartImage` 启动系统，以及基于 `EFI_SIMPLE_FILE_SYSTEM_PROTOCOL` 的 FAT/ESP 分区目录浏览与任意 `.efi` 镜像启动。
  - `src/config.rs`：优先通过 `EFI_HII_CONFIG_ROUTING_PROTOCOL::RouteConfig` 同步写回 NVRAM 与 AMD APCB（失败时回退 `SetVariable`），支持内存暂存与 `F10` 统一保存。
  - `src/fallback.rs`：精确复刻原版 `SetupUtilityApp` 协议链（`EFI_SETUP_UTILITY_APPLICATION_PROTOCOL` + `FormBrowser2::SendForm` + `SetupUtility::StartEntry` 备选），支持按 `F9` 一键进入原厂 Insyde Setup 或直接唤起指定原厂 FormSet（如 `DeviceManager` / `SecureBootMgrDxe`）；完整保留 `FrontPageDxe` 保障 Crisis Recovery 安全。

## 快捷键说明

| 按键 | 功能 |
|---|---|
| `Tab` | 切换左栏（分类/配置集）与右栏（选项列表）焦点 |
| `Left` / `Right` | 左栏：切换顶层分类；右栏：修改枚举/复选框/数值 |
| `Up` / `Down` | 上下移动选项或配置集 |
| `Enter` | 左栏：进入右栏；右栏：进入 `REF` 子菜单或切换枚举/开关 |
| `H` | 一键显示/隐藏 `suppressif` 隐藏选项（标注 `[H]`） |
| `L` | 切换界面语言（`zh-CN` / `en-US`） |
| `R` | 重新扫描 HII FormSet |
| `F9` | 一键切回原厂 Insyde H2O Setup（处理密码/安全启动等专有弹窗） |
| `F10` | 将所有已修改（`[M]`）变量区写入 NVRAM |
| `ESC` | 返回上级子菜单 / 回到左栏 / 退出到 BDS（有未保存更改时二次确认） |

## 构建、测试与打包

```powershell
# 1. Host 单元测试（使用仓库真实 AMD CBS / Insyde SetupUtility / MI LANTING TTF 验证）
cargo test --manifest-path tools/kurisu-setup/Cargo.toml --target x86_64-pc-windows-msvc --lib -- --nocapture

# 2. 编译 Release EFI 并打包 APP + LANG + 自定义中文 TTF 到 tools/kurisu-setup/dist/
powershell -NoProfile -ExecutionPolicy Bypass -File tools/kurisu-setup/pack-ffs.ps1 -Build -FontPath "path\to\your-cjk-subset.ttf"
```

### 中文 TTF 字库裁剪建议（控制 Flash 空间）
外层 FV1 压缩后剩余约 **3.2 MB**，建议将中文字体（如思源黑体 / 霞鹜文楷 / 得意黑等 TTF）裁剪为常用汉字（如 ASCII + GB2312 6763 字或通用规范汉字 3500 字），未压缩约 **1.0–2.5 MB**（LZMA 压缩后约 **0.6–1.4 MB**）：
```powershell
pip install fonttools
pyftsubset SourceHanSansCN-Regular.ttf --unicodes="U+0020-007E,U+2000-206F,U+3000-303F,U+4E00-9FFF,U+FF00-FFEF" --output-file="kurisu-zh.ttf"
```

## 真机部署步骤（请先按 `RUNBOOK.md` 做好编程器整片备份）

```powershell
# 1. 恢复原厂 FV1（移除旧的 kurisu_* 与自制 SetupUtilityApp）
powershell -NoProfile -ExecutionPolicy Bypass -File scripts/init.ps1

# 2. 构建：setup/runtime pack-ffs -> rseze mkfv(FV04) -> pack -> HFDM -> 签名
#    build.ps1 会调用 tools/kurisu-runtime/pack-ffs.ps1 把 app/字库/词典/背景放进 FV04，
#    并运行 scripts/patch_frontpage_setup_guid.py 把 FrontPage 的 Setup GUID 改到 ...4D20
powershell -NoProfile -ExecutionPolicy Bypass -File scripts/build.ps1 bin
```

FV04 的清单 `tools/kurisu-runtime/fv04.json` 由 runtime 打包脚本按实际产物生成；
不要再手工把 `dist/*.ffs` 复制进 `src/FV01`。

> **QEMU/OVMF 预览**：将 `tools/kurisu-setup/dist/kurisu-setup.efi` 放入 FAT 分区镜像的 `\EFI\BOOT\BOOTX64.EFI`，使用 QEMU + OVMF 启动即可直接预览 UI（本机 QEMU 需先将 `work/sdl3` 加入 `PATH`，见 `docs/firmware-layout.md`）。
