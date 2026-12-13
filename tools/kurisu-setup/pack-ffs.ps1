<#
.SYNOPSIS
    Packages kurisu-setup.efi and optional TTF font / language override / background wallpaper into PI-compliant FFS files.
.DESCRIPTION
    1. Wraps kurisu-setup.efi into EFI_FV_FILETYPE_APPLICATION (0x09) FFS
       (GUID 7A1F4B20-9C3E-4D51-A826-10C9E3B74D20, the Kurisu FV04 Setup app
       GUID patched into FrontPageDxe by scripts/patch_frontpage_setup_guid.py).
    2. Wraps -LangPath (defaults to assets\lang-zh.txt) into FREEFORM RAW FFS
       (GUID 7A1F4B20-9C3E-4D51-A826-10C9E3B74D02).
    3. Wraps -BgPath (defaults to ..\..\inputs\custom_ui\background.png if present; auto-resizes to
       max 1920px wide PNG for fast UEFI boot) into FREEFORM RAW FFS
       (GUID 7A1F4B20-9C3E-4D51-A826-10C9E3B74D03).
    4. Wraps -FontPath (optional TTF/OTF file) into FREEFORM RAW FFS
       (GUID 7A1F4B20-9C3E-4D51-A826-10C9E3B74D01).
    All outputs go to tools/kurisu-setup/dist/ and NEVER overwrite src/FV01/.
#>
param(
    [switch]$Build,
    [string]$EfiPath = "",
    [string]$FontPath = "",
    [string]$LangPath = "",
    [string]$BgPath = "",
    [switch]$SkipBg,
    [int]$BgMaxWidth = 1920,
    [string]$OutDir = "",
    [string]$UiName = "SetupUtilityApp",
    [string]$VersionStr = "1.0"
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$Root = $PSScriptRoot
if ([string]::IsNullOrWhiteSpace($EfiPath)) {
    $EfiPath = Join-Path $Root "target\x86_64-unknown-uefi\release\kurisu-setup.efi"
}
if ([string]::IsNullOrWhiteSpace($OutDir)) {
    $OutDir = Join-Path $Root "dist"
}
if ([string]::IsNullOrWhiteSpace($LangPath)) {
    $defaultLang = Join-Path $Root "assets\lang-zh.txt"
    if (Test-Path $defaultLang) { $LangPath = $defaultLang }
}
if (-not $SkipBg -and [string]::IsNullOrWhiteSpace($BgPath)) {
    $defaultBg = Join-Path $Root "..\..\inputs\custom_ui\background.png"
    if (Test-Path $defaultBg) { $BgPath = (Resolve-Path $defaultBg).Path }
}

if ($Build) {
    Write-Host "[kurisu-setup] Building release EFI..." -ForegroundColor Cyan
    Push-Location $Root
    try {
        cargo build --release
        if ($LASTEXITCODE -ne 0) {
            throw "cargo build --release failed with exit code $LASTEXITCODE"
        }
    } finally {
        Pop-Location
    }
}

if (-not (Test-Path $EfiPath)) {
    throw "EFI binary not found: $EfiPath (run with -Build or 'cargo build --release' first)"
}

$efiBytes = [System.IO.File]::ReadAllBytes($EfiPath)
if ($efiBytes.Length -lt 64 -or $efiBytes[0] -ne 0x4D -or $efiBytes[1] -ne 0x5A) {
    throw "Invalid PE/EFI binary (missing MZ header): $EfiPath"
}

function New-SectionBytes([byte]$Type, [byte[]]$Payload) {
    $total = 4 + $Payload.Length
    if ($total -ge 0xFFFFFF) {
        throw "Section size 0x$($total.ToString('X')) exceeds 24-bit PI section limit (~16MB)"
    }
    $buf = New-Object byte[] $total
    $buf[0] = [byte]($total -band 0xFF)
    $buf[1] = [byte](($total -shr 8) -band 0xFF)
    $buf[2] = [byte](($total -shr 16) -band 0xFF)
    $buf[3] = $Type
    [System.Array]::Copy($Payload, 0, $buf, 4, $Payload.Length)
    return ,$buf
}

function Add-Aligned4([System.Collections.Generic.List[byte]]$List) {
    while (($List.Count % 4) -ne 0) { $List.Add(0x00) }
}

function New-FfsFile([string]$GuidStr, [byte]$FileType, [byte[]]$BodyBytes) {
    $ffsSize = 24 + $BodyBytes.Length
    if ($ffsSize -gt 0xFFFFFF) {
        throw "FFS size 0x$($ffsSize.ToString('X')) exceeds 24-bit FFS header limit (16MB)"
    }
    $guid = [Guid]$GuidStr
    $guidBytes = $guid.ToByteArray()

    $hdr = New-Object byte[] 24
    [System.Array]::Copy($guidBytes, 0, $hdr, 0, 16)
    $hdr[16] = 0x00
    $hdr[17] = 0xAA
    $hdr[18] = $FileType
    $hdr[19] = 0x00
    $hdr[20] = [byte]($ffsSize -band 0xFF)
    $hdr[21] = [byte](($ffsSize -shr 8) -band 0xFF)
    $hdr[22] = [byte](($ffsSize -shr 16) -band 0xFF)
    $hdr[23] = 0x00

    [int]$sum = 0
    for ($i = 0; $i -lt 24; $i++) {
        if ($i -eq 16 -or $i -eq 17 -or $i -eq 23) { continue }
        $sum = ($sum + $hdr[$i]) -band 0xFF
    }
    $hdr[16] = [byte]((256 - $sum) -band 0xFF)
    $hdr[23] = 0xF8

    $ffsBytes = New-Object byte[] $ffsSize
    [System.Array]::Copy($hdr, 0, $ffsBytes, 0, 24)
    [System.Array]::Copy($BodyBytes, 0, $ffsBytes, 24, $BodyBytes.Length)
    return @{ Bytes = $ffsBytes; HdrCksum = $hdr[16] }
}

function Get-ScaledPngBytes([string]$Path, [int]$MaxW) {
    Add-Type -AssemblyName System.Drawing
    $img = [System.Drawing.Image]::FromFile($Path)
    try {
        if ($img.Width -le $MaxW) {
            return ,[System.IO.File]::ReadAllBytes($Path)
        }
        $newW = $MaxW
        $newH = [int][Math]::Round($img.Height * ($MaxW / [double]$img.Width))
        $bmp = New-Object System.Drawing.Bitmap $newW, $newH, ([System.Drawing.Imaging.PixelFormat]::Format24bppRgb)
        try {
            $g = [System.Drawing.Graphics]::FromImage($bmp)
            try {
                $g.InterpolationMode = [System.Drawing.Drawing2D.InterpolationMode]::HighQualityBicubic
                $g.DrawImage($img, 0, 0, $newW, $newH)
            } finally {
                $g.Dispose()
            }
            $ms = New-Object System.IO.MemoryStream
            try {
                $bmp.Save($ms, [System.Drawing.Imaging.ImageFormat]::Png)
                return ,$ms.ToArray()
            } finally {
                $ms.Dispose()
            }
        } finally {
            $bmp.Dispose()
        }
    } finally {
        $img.Dispose()
    }
}

New-Item -ItemType Directory -Force -Path $OutDir | Out-Null

# 1. SetupUtilityApp APPLICATION FFS
$secPe32 = New-SectionBytes 0x10 $efiBytes
$uiBytes = [System.Text.Encoding]::Unicode.GetBytes($UiName + "`0")
$secUi = New-SectionBytes 0x15 $uiBytes
$verStrBytes = [System.Text.Encoding]::Unicode.GetBytes($VersionStr + "`0")
$verPayload = New-Object byte[] (2 + $verStrBytes.Length)
[System.Array]::Copy($verStrBytes, 0, $verPayload, 2, $verStrBytes.Length)
$secVer = New-SectionBytes 0x14 $verPayload

$appBody = New-Object 'System.Collections.Generic.List[byte]'
$appBody.AddRange($secPe32)
Add-Aligned4 $appBody
$appBody.AddRange($secUi)
Add-Aligned4 $appBody
$appBody.AddRange($secVer)

$appFfs = New-FfsFile "7A1F4B20-9C3E-4D51-A826-10C9E3B74D20" 0x09 ($appBody.ToArray())
$appOut = Join-Path $OutDir "128_T09_SetupUtilityApp_7a1f4b20-9c3e-4d51-a826-10c9e3b74d20.ffs"
$efiOut = Join-Path $OutDir "kurisu-setup.efi"
[System.IO.File]::WriteAllBytes($appOut, $appFfs.Bytes)
[System.IO.File]::WriteAllBytes($efiOut, $efiBytes)

Write-Host "[kurisu-setup] Packed APPLICATION FFS:" -ForegroundColor Green
Write-Host "  EFI  : $efiOut ($($efiBytes.Length) bytes)"
Write-Host "  FFS  : $appOut ($($appFfs.Bytes.Length) bytes, hdr_cksum=0x$($appFfs.HdrCksum.ToString('X2')))"

# 2. Language Override Pack FREEFORM RAW FFS
if (-not [string]::IsNullOrWhiteSpace($LangPath)) {
    if (-not (Test-Path $LangPath)) { throw "Language file not found: $LangPath" }
    $langBytes = [System.IO.File]::ReadAllBytes($LangPath)
    $secRaw = New-SectionBytes 0x19 $langBytes
    $langFfs = New-FfsFile "7A1F4B20-9C3E-4D51-A826-10C9E3B74D02" 0x02 $secRaw
    $langOut = Join-Path $OutDir "kurisu_lang_7a1f4b20-9c3e-4d51-a826-10c9e3b74d02.ffs"
    [System.IO.File]::WriteAllBytes($langOut, $langFfs.Bytes)
    Write-Host "[kurisu-setup] Packed LANG FREEFORM FFS:" -ForegroundColor Green
    Write-Host "  LANG : $langOut ($($langFfs.Bytes.Length) bytes, hdr_cksum=0x$($langFfs.HdrCksum.ToString('X2')))"
}

# 3. Background Wallpaper FREEFORM RAW FFS
if (-not $SkipBg -and -not [string]::IsNullOrWhiteSpace($BgPath)) {
    if (-not (Test-Path $BgPath)) { throw "Background PNG not found: $BgPath" }
    $bgBytes = Get-ScaledPngBytes $BgPath $BgMaxWidth
    $secRaw = New-SectionBytes 0x19 $bgBytes
    $bgFfs = New-FfsFile "7A1F4B20-9C3E-4D51-A826-10C9E3B74D03" 0x02 $secRaw
    $bgOut = Join-Path $OutDir "kurisu_bg_7a1f4b20-9c3e-4d51-a826-10c9e3b74d03.ffs"
    [System.IO.File]::WriteAllBytes($bgOut, $bgFfs.Bytes)
    Write-Host "[kurisu-setup] Packed BG FREEFORM FFS:" -ForegroundColor Green
    Write-Host "  BG   : $bgOut ($($bgFfs.Bytes.Length) bytes, hdr_cksum=0x$($bgFfs.HdrCksum.ToString('X2')))"
}

# 4. Optional TTF/OTF Font FREEFORM RAW FFS
if (-not [string]::IsNullOrWhiteSpace($FontPath)) {
    if (-not (Test-Path $FontPath)) { throw "Font file not found: $FontPath" }
    $fontBytes = [System.IO.File]::ReadAllBytes($FontPath)
    $secRaw = New-SectionBytes 0x19 $fontBytes
    $fontFfs = New-FfsFile "7A1F4B20-9C3E-4D51-A826-10C9E3B74D01" 0x02 $secRaw
    $fontOut = Join-Path $OutDir "kurisu_font_7a1f4b20-9c3e-4d51-a826-10c9e3b74d01.ffs"
    [System.IO.File]::WriteAllBytes($fontOut, $fontFfs.Bytes)
    Write-Host "[kurisu-setup] Packed FONT FREEFORM FFS:" -ForegroundColor Green
    Write-Host "  FONT : $fontOut ($($fontFfs.Bytes.Length) bytes, hdr_cksum=0x$($fontFfs.HdrCksum.ToString('X2')))"
}
