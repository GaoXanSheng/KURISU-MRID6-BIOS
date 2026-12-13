<#
.SYNOPSIS
    Packages the Kurisu FV04 payload (loader / runtime driver / Setup app / assets / ESL) into PI-compliant FFS files.
.DESCRIPTION
    The setup app, font, language pack and background are emitted by
    tools/kurisu-setup/pack-ffs.ps1 into tools/kurisu-setup/dist.  This script
    emits the additional FFS files that live in the independent FV04 volume, or
    in FV1 for the loader:

      1. KurisuLoaderDxe      DRIVER     7A1F4B20-...-10C9E3B74D11   (goes into FV1)
      2. KurisuRuntimeDxe     DRIVER     7A1F4B20-...-10C9E3B74D10   (FV04)
      3. SetupUtilityApp      APPLICATION 7A1F4B20-...-10C9E3B74D20  (FV04)
      4. Font / Lang / Bg     FREEFORM   7A1F4B20-...-D01 / D02 / D03 (FV04)
      5. SecureFlash ESL      FREEFORM   7A1F4B20-...-10C9E3B74D21   (FV04)

    Driver images are PE32+ files whose subsystem must be
    EFI_BOOT_SERVICE_DRIVER (0x0B) for BootServices->LoadImage to accept them.
    rustc emits them as EFI_APPLICATION (0x0A), so New-DriverFfs patches the
    subsystem field at PE header + 0x5C before FFS wrapping.  The Setup app is
    intentionally kept at 0x0A.

    Outputs go to tools/kurisu-runtime/dist/.  Nothing under src/ is modified.
#>
param(
    [switch]$Build,
    [string]$LoaderEfiPath = "",
    [string]$RuntimeEfiPath = "",
    [string]$SetupEfiPath = "",
    [string]$FontPath = "",
    [string]$LangPath = "",
    [string]$BgPath = "",
    [string]$EslPath = "",
    [switch]$SkipBg,
    [int]$BgMaxWidth = 1920,
    [string]$OutDir = "",
    [string]$UiName = "SetupUtilityApp",
    [string]$VersionStr = "1.0"
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$Root = $PSScriptRoot
if ([string]::IsNullOrWhiteSpace($LoaderEfiPath)) {
    $LoaderEfiPath = Join-Path $Root "target\x86_64-unknown-uefi\release\kurisu-loader.efi"
}
if ([string]::IsNullOrWhiteSpace($RuntimeEfiPath)) {
    $RuntimeEfiPath = Join-Path $Root "target\x86_64-unknown-uefi\release\kurisu-runtime.efi"
}
if ([string]::IsNullOrWhiteSpace($SetupEfiPath)) {
    $SetupEfiPath = Join-Path $Root "..\kurisu-setup\target\x86_64-unknown-uefi\release\kurisu-setup.efi"
}
if ([string]::IsNullOrWhiteSpace($OutDir)) {
    $OutDir = Join-Path $Root "dist"
}
if ([string]::IsNullOrWhiteSpace($LangPath)) {
    $defaultLang = Join-Path $Root "..\kurisu-setup\assets\lang-zh.txt"
    if (Test-Path $defaultLang) { $LangPath = (Resolve-Path $defaultLang).Path }
}
if ([string]::IsNullOrWhiteSpace($FontPath)) {
    $defaultFont = Join-Path $Root "..\kurisu-setup\dist\kurisu-font-subset.ttf"
    if (Test-Path $defaultFont) { $FontPath = (Resolve-Path $defaultFont).Path }
}
if (-not $SkipBg -and [string]::IsNullOrWhiteSpace($BgPath)) {
    $defaultBg = Join-Path $Root "..\..\inputs\custom_ui\background.png"
    if (Test-Path $defaultBg) { $BgPath = (Resolve-Path $defaultBg).Path }
}
if ([string]::IsNullOrWhiteSpace($EslPath)) {
    $EslPath = Join-Path $Root "..\..\build\identity\KURISU-MRID6-23.esl"
}

if ($Build) {
    Write-Host "[kurisu-runtime] Building release EFI (loader + runtime)..." -ForegroundColor Cyan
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

# ---------------------------------------------------------------------------
# PI FFS / section helpers (same layout as tools/kurisu-setup/pack-ffs.ps1).
# ---------------------------------------------------------------------------

function New-SectionBytes([byte]$SectionType, [byte[]]$Payload) {
    $total = 4 + $Payload.Length
    if ($total -ge 0xFFFFFF) {
        throw "Section size 0x$($total.ToString('X')) exceeds 24-bit PI section limit (~16MB)"
    }
    $buf = New-Object byte[] $total
    $buf[0] = [byte]($total -band 0xFF)
    $buf[1] = [byte](($total -shr 8) -band 0xFF)
    $buf[2] = [byte](($total -shr 16) -band 0xFF)
    $buf[3] = $SectionType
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

# ---------------------------------------------------------------------------
# PE helpers: driver subsystem patch.
# ---------------------------------------------------------------------------

function Get-PeHeaderOffset([byte[]]$Bytes) {
    if ($Bytes.Length -lt 0x40 -or $Bytes[0] -ne 0x4D -or $Bytes[1] -ne 0x5A) {
        throw "Invalid PE/EFI binary (missing MZ header)"
    }
    $peOff = [BitConverter]::ToUInt32($Bytes, 0x3C)
    if ($peOff + 0x60 -gt $Bytes.Length) {
        throw "Invalid PE/EFI binary (e_lfanew out of range)"
    }
    if ($Bytes[$peOff] -ne 0x50 -or $Bytes[$peOff + 1] -ne 0x45 -or
        $Bytes[$peOff + 2] -ne 0x00 -or $Bytes[$peOff + 3] -ne 0x00) {
        throw "Invalid PE/EFI binary (missing PE signature)"
    }
    $magic = [BitConverter]::ToUInt16($Bytes, [int]$peOff + 0x18)
    if ($magic -ne 0x20B) {
        throw "Expected PE32+ optional header (magic 0x$($magic.ToString('X')), want 0x20B)"
    }
    return [int]$peOff
}

function Get-PeSubsystem([byte[]]$Bytes) {
    $peOff = Get-PeHeaderOffset $Bytes
    return [BitConverter]::ToUInt16($Bytes, $peOff + 0x5C)
}

function Set-PeSubsystem([byte[]]$Bytes, [UInt16]$Subsystem) {
    $peOff = Get-PeHeaderOffset $Bytes
    $subOff = $peOff + 0x5C
    $patched = [byte[]]$Bytes.Clone()
    $patched[$subOff] = [byte]($Subsystem -band 0xFF)
    $patched[$subOff + 1] = [byte](($Subsystem -shr 8) -band 0xFF)
    return ,$patched
}

function New-DxeDepexSection([string]$ProtocolGuidStr) {
    # PI 1.7 DXE dependency expression: PUSH <ProtocolGuid> (0x02), END (0x08).
    $guidBytes = ([Guid]$ProtocolGuidStr).ToByteArray()
    $payload = New-Object byte[] (1 + 16 + 1)
    $payload[0] = 0x02
    [System.Array]::Copy($guidBytes, 0, $payload, 1, 16)
    $payload[17] = 0x08
    return New-SectionBytes 0x13 $payload
}

function New-ExecutableBody([byte[]]$ImageBytes, [string]$Name, [string]$Version, [byte[]]$DepexSection = $null) {
    $secPe32 = New-SectionBytes 0x10 $ImageBytes
    $uiBytes = [System.Text.Encoding]::Unicode.GetBytes($Name + "`0")
    $secUi = New-SectionBytes 0x15 $uiBytes
    $verStrBytes = [System.Text.Encoding]::Unicode.GetBytes($Version + "`0")
    $verPayload = New-Object byte[] (2 + $verStrBytes.Length)
    [System.Array]::Copy($verStrBytes, 0, $verPayload, 2, $verStrBytes.Length)
    $secVer = New-SectionBytes 0x14 $verPayload

    $body = New-Object 'System.Collections.Generic.List[byte]'
    if ($null -ne $DepexSection -and $DepexSection.Length -gt 0) {
        $body.AddRange($DepexSection)
        Add-Aligned4 $body
    }
    $body.AddRange($secPe32)
    Add-Aligned4 $body
    $body.AddRange($secUi)
    Add-Aligned4 $body
    $body.AddRange($secVer)
    return ,$body.ToArray()
}

function New-DriverFfs([string]$GuidStr, [string]$Name, [string]$EfiPath, [string]$DepexProtocolGuid = "") {
    if (-not (Test-Path $EfiPath)) {
        throw "Driver EFI binary not found: $EfiPath"
    }
    $image = [System.IO.File]::ReadAllBytes((Resolve-Path $EfiPath).Path)
    $subsystem = Get-PeSubsystem $image
    if ($subsystem -ne 0x0B) {
        Write-Host "[kurisu-runtime]   $Name subsystem 0x$($subsystem.ToString('X2')) -> 0x0B (EFI_BOOT_SERVICE_DRIVER)" -ForegroundColor DarkGray
        $image = Set-PeSubsystem $image 0x0B
    }
    if ((Get-PeSubsystem $image) -ne 0x0B) {
        throw "Failed to patch PE subsystem for $Name"
    }
    $depex = if ([string]::IsNullOrWhiteSpace($DepexProtocolGuid)) { $null } else { New-DxeDepexSection $DepexProtocolGuid }
    $body = New-ExecutableBody $image $Name $VersionStr $depex
    return New-FfsFile $GuidStr 0x07 $body
}

function New-ApplicationFfs([string]$GuidStr, [string]$Name, [string]$EfiPath) {
    if (-not (Test-Path $EfiPath)) {
        throw "Application EFI binary not found: $EfiPath"
    }
    $image = [System.IO.File]::ReadAllBytes((Resolve-Path $EfiPath).Path)
    $subsystem = Get-PeSubsystem $image
    if ($subsystem -ne 0x0A) {
        throw "Setup app subsystem is 0x$($subsystem.ToString('X2')), expected 0x0A (EFI_APPLICATION); refusing to patch it"
    }
    $body = New-ExecutableBody $image $Name $VersionStr
    return New-FfsFile $GuidStr 0x09 $body
}

function New-FreeformRawFfs([string]$GuidStr, [string]$Path, [string]$Label) {
    if (-not (Test-Path $Path)) {
        throw "$Label file not found: $Path"
    }
    $bytes = [System.IO.File]::ReadAllBytes((Resolve-Path $Path).Path)
    $secRaw = New-SectionBytes 0x19 $bytes
    return New-FfsFile $GuidStr 0x02 $secRaw
}

function Write-FfsResult([string]$Label, [string]$GuidStr, [string]$FileName, $Ffs) {
    $out = Join-Path $OutDir $FileName
    [System.IO.File]::WriteAllBytes($out, $Ffs.Bytes)
    Write-Host ("[kurisu-runtime] {0,-10} {1}" -f $Label, $out) -ForegroundColor Green
    Write-Host ("                  {0} bytes, hdr_cksum=0x{1:X2}, guid={2}" -f $Ffs.Bytes.Length, $Ffs.HdrCksum, $GuidStr)
}

New-Item -ItemType Directory -Force -Path $OutDir | Out-Null

# 1. KurisuLoaderDxe (DRIVER, goes into FV1; wait for gEfiVariableArchProtocolGuid)
$loaderFfs = New-DriverFfs "7A1F4B20-9C3E-4D51-A826-10C9E3B74D11" "KurisuLoaderDxe" $LoaderEfiPath `
    -DepexProtocolGuid "1E5668E2-8481-11D4-BCF1-0080C73C8881"
Write-FfsResult "LOADER" "7a1f4b20-9c3e-4d51-a826-10c9e3b74d11" `
    "KurisuLoaderDxe_7a1f4b20-9c3e-4d51-a826-10c9e3b74d11.ffs" $loaderFfs

# 2. KurisuRuntimeDxe (DRIVER, FV04)
$runtimeFfs = New-DriverFfs "7A1F4B20-9C3E-4D51-A826-10C9E3B74D10" "KurisuRuntimeDxe" $RuntimeEfiPath
Write-FfsResult "RUNTIME" "7a1f4b20-9c3e-4d51-a826-10c9e3b74d10" `
    "KurisuRuntimeDxe_7a1f4b20-9c3e-4d51-a826-10c9e3b74d10.ffs" $runtimeFfs

# 3. SetupUtilityApp (APPLICATION, FV04)
$appFfs = New-ApplicationFfs "7A1F4B20-9C3E-4D51-A826-10C9E3B74D20" $UiName $SetupEfiPath
Write-FfsResult "APP" "7a1f4b20-9c3e-4d51-a826-10c9e3b74d20" `
    "128_T09_SetupUtilityApp_7a1f4b20-9c3e-4d51-a826-10c9e3b74d20.ffs" $appFfs

# 4. FREEFORM assets (FV04): font / language / background.
#    fv04.json is generated below from the entries actually emitted, so a
#    clean checkout without a font still produces an assemblable volume.
$emitted = New-Object 'System.Collections.Generic.List[object]'
$emitted.Add(@{ File = "dist/KurisuRuntimeDxe_7a1f4b20-9c3e-4d51-a826-10c9e3b74d10.ffs"; Typ = 7 })
$emitted.Add(@{ File = "dist/128_T09_SetupUtilityApp_7a1f4b20-9c3e-4d51-a826-10c9e3b74d20.ffs"; Typ = 9 })

if ([string]::IsNullOrWhiteSpace($FontPath)) {
    $defaultFont = Join-Path $Root "..\kurisu-setup\dist\kurisu-font-subset.ttf"
    if (Test-Path $defaultFont) { $FontPath = (Resolve-Path $defaultFont).Path }
}
if (-not [string]::IsNullOrWhiteSpace($FontPath)) {
    $fontFfs = New-FreeformRawFfs "7A1F4B20-9C3E-4D51-A826-10C9E3B74D01" $FontPath "Font"
    Write-FfsResult "FONT" "7a1f4b20-9c3e-4d51-a826-10c9e3b74d01" `
        "kurisu_font_7a1f4b20-9c3e-4d51-a826-10c9e3b74d01.ffs" $fontFfs
    $emitted.Add(@{ File = "dist/kurisu_font_7a1f4b20-9c3e-4d51-a826-10c9e3b74d01.ffs"; Typ = 2 })
} else {
    Write-Host "[kurisu-runtime] WARNING: no font supplied; FV04 will fall back to the built-in 8x16 ASCII font" -ForegroundColor Yellow
}

if (-not [string]::IsNullOrWhiteSpace($LangPath)) {
    $langFfs = New-FreeformRawFfs "7A1F4B20-9C3E-4D51-A826-10C9E3B74D02" $LangPath "Language"
    Write-FfsResult "LANG" "7a1f4b20-9c3e-4d51-a826-10c9e3b74d02" `
        "kurisu_lang_7a1f4b20-9c3e-4d51-a826-10c9e3b74d02.ffs" $langFfs
    $emitted.Add(@{ File = "dist/kurisu_lang_7a1f4b20-9c3e-4d51-a826-10c9e3b74d02.ffs"; Typ = 2 })
}

if (-not $SkipBg -and -not [string]::IsNullOrWhiteSpace($BgPath)) {
    $bgBytes = Get-ScaledPngBytes $BgPath $BgMaxWidth
    $secRaw = New-SectionBytes 0x19 $bgBytes
    $bgFfs = New-FfsFile "7A1F4B20-9C3E-4D51-A826-10C9E3B74D03" 0x02 $secRaw
    Write-FfsResult "BG" "7a1f4b20-9c3e-4d51-a826-10c9e3b74d03" `
        "kurisu_bg_7a1f4b20-9c3e-4d51-a826-10c9e3b74d03.ffs" $bgFfs
    $emitted.Add(@{ File = "dist/kurisu_bg_7a1f4b20-9c3e-4d51-a826-10c9e3b74d03.ffs"; Typ = 2 })
}

# 5. SecureFlash trust anchor ESL (FREEFORM, FV04)
$eslFfs = New-FreeformRawFfs "7A1F4B20-9C3E-4D51-A826-10C9E3B74D21" $EslPath "SecureFlash ESL"
Write-FfsResult "ESL" "7a1f4b20-9c3e-4d51-a826-10c9e3b74d21" `
    "kurisu_esl_7a1f4b20-9c3e-4d51-a826-10c9e3b74d21.ffs" $eslFfs
$emitted.Add(@{ File = "dist/kurisu_esl_7a1f4b20-9c3e-4d51-a826-10c9e3b74d21.ffs"; Typ = 2 })

# 6. Generate the rseze mkfv manifest from the files just emitted.
$manifest = [ordered]@{
    guid      = "7a1f4b20-9c3e-4d51-a826-10c9e3b74d00"
    attr      = 327423
    hdr_len   = 72
    block_len = 4096
    size      = 4194304
    entries   = @(foreach ($e in $emitted) {
        [ordered]@{ file = $e.File; typ = $e.Typ; pad = $false }
    })
}
# rseze mkfv resolves entry paths relative to the manifest directory.  The
# manifest lives in dist/, while the emitted entries are written as
# "dist/<name>"; rewrite them to plain file names so both locations work.
for ($i = 0; $i -lt $manifest.entries.Count; $i++) {
    $manifest.entries[$i].file = [System.IO.Path]::GetFileName($manifest.entries[$i].file)
}
$manifestPath = Join-Path $OutDir "fv04.json"
$json = $manifest | ConvertTo-Json -Depth 5
[System.IO.File]::WriteAllText($manifestPath, $json + "`n", [System.Text.UTF8Encoding]::new($false))
Write-Host "[kurisu-runtime] FV04 manifest -> $manifestPath ($($emitted.Count) entries)" -ForegroundColor Green
