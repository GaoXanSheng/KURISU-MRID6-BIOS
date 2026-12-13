# 镜像格式与签名算法

## 1. 更新包布局（35.5MB PE，V33 / V40 通用）

```
0x00000000  PE32+ 头（4 section；.reloc 覆盖整段 payload）
0x00000280  stub 代码 / 元数据
0x001DFE90  32MB SPI 镜像            ← BIOSCER 恰好覆盖这一段
0x021ED098  "$_IFLASH_BIOSCER" + 0x108 + 0x100 + 256B RSA 签名   (V40；V33 为 0x21ED058)
  +0x148    "$_IFLASH_BIOSCR2" + 内联 PKCS#7 (1360B)
0x021ED740  PE 证书表 WIN_CERTIFICATE (0x558) + PKCS#7
```

V33：trailer 0x21ED058，证书表 0x21ED700。文件大小 35,576,920 / 35,576,984。

## 2. 三层签名

| 层 | 位置 | 算法 | 覆盖 |
|---|---|---|---|
| A `BIOSCER` | trailer+0x18，256B | RSA-2048 PKCS#1v1.5 / SHA256 | **SHA256(32MB payload)** |
| B 内联 PKCS#7 | `BIOSCR2` 内，1360B | Authenticode(SHA256) | inner digest 为历史值，不参与 PE 校验 |
| C PE 证书表 PKCS#7 | `cert_rva+8`，1360B | Authenticode(SHA256) | PE Authenticode hash |

### 2.1 层次-偏移-覆盖对象（本仓库镜像）

| 层 | 偏移 | 长度 | 所在节 | 覆盖对象 |
|---|---|---|---|---|
| A `$_IFLASH_BIOSCER` | 0x21ED058，签名 0x21ED070 | 256B | trailer | SHA256(32MB payload @ 0x1DFE90) |
| B 内联 PKCS#7 | 0x21ED1A0 | 1360B | `$_IFLASH_BIOSCR2`（节头 0x21ED178） | 无有效覆盖区间（见下） |
| C PE 证书表 PKCS#7 | 0x21ED708 | 1360B | PE 证书表（`WIN_CERTIFICATE` 0x558 @ 0x21ED700） | PE Authenticode hash |

B 的 inner digest 是厂商历史遗留字段，不参与 PE 校验；C 的 inner digest 与独立重算的
Authenticode hash 逐字节相等。

## 3. 逐条规则（逆向确认）

1. **BIOSCER** = `RSA_sign(SHA256(payload32MB))`，可直接用公钥解密反推验证。
2. **Authenticode hash** = `SHA256( headers[0:0x120] + [0x124:cert_entry] + [cert_entry+8:SizeOfHeaders] + 各 section raw 数据 )`
   —— 即排除 CheckSum 字段、证书表目录项、证书表本体。
3. **SpcIndirectDataContent** = `30 4C | 30 17 06 0A …(spcPeImageData) | 30 31 … 04 20 <digest>`
   - 层 C 的 `<digest>` = 第 2 条的 Authenticode hash
   - 层 B 保持原值不动（写入会改变被签名区域，且厂商自己也不匹配）
4. **PKCS#7 messageDigest 属性** = `SHA256(SpcIndirectDataContent 的 76 字节内容，去掉 30 4C 头)`
   —— 非标准（标准为对完整 DER 取哈希），照抄厂商行为。
5. **PKCS#7 signature** = `RSA_sign(SHA256(authenticatedAttributes DER，首字节 A0 改成 31))`
6. 证书 DER 原地替换，两层 PKCS#7 各一份，文件大小不变（证书 781B 时）。

## 3.1 SignerInfo 的 IssuerAndSerialNumber 必须随证书同步重写

p7 里 `SignerInfo.sid` 是 `IssuerAndSerialNumber`，其 `issuer` 是一份**独立副本**的 Name DER，
不是对证书的引用。只换证书不换 sid，消费方（Windows `Get-AuthenticodeSignature` / 更新器）按
sid 的 issuer+serial 到证书集合里找签名者，找不到就报「消息签名者的证书无效，或找不到」，
`SignerCertificate` 为空。官方包 p7 内 issuer Name DER 出现在 `0xbb`(cert subject)、
`0xf0`(cert issuer)、`0x25f`(SKI 扩展内的 issuer 副本)、`0x3a7`(SignerInfo sid)；只替换前两处，
`0x3a7` 仍是官方旧值。

长度补偿规则：p7 总长固定 1360B，所以

```
len(new_cert) = len(old_cert) + len(old_issuer_der) - len(new_issuer_der)
```

官方 `CN=mrid6-23`（PRINTABLESTRING）issuer DER 21B，我们的 `CN=KURISU-MRID6-23`
（UTF8STRING）issuer DER 28B，差 7B，故新证书 781 - 7 = **774B**。替换 issuer 后，
`SignerInfo` 的 SEQUENCE 长度 +7、其父 SET 长度 +7；`signedData` 的 SEQUENCE 与 p7 总长不变。
这些长度字段必须一起改，否则 DER 结构非法。`fwkit.rewrite_p7` 用 `der_replace` 沿父链改长度。

serial 保持不变（官方 `4BE968D6DB3929874ADEC2C3DB4A91EC`），否则 sid 的 serial 也要变，长度又得重算。

## 4. 重签顺序（关键）

内联 PKCS#7 与 BIOSCER 签名都**位于 Authenticode 覆盖区内**，所以：

```
1) patch payload
2) 重签内联 PKCS#7（换证书 + 重算 messageDigest + 重签签名，inner digest 不动）
3) 重签 BIOSCER（对新的 32MB payload 取哈希）
4) 计算 Authenticode hash（此时 PE 内容已定型）
5) 重签 PE 证书表 PKCS#7（在覆盖区外，写入不影响 hash）
6) 更新 PE Checksum（不参与 hash）
```

顺序错了必然出现 `authenticode BAD` 或自引用死循环。

## 5. 32MB SPI 布局（V35 dump）

```
0x00000000  AMD PSP / descriptor 区
0x01000000  NVRAM store (0x51000)
0x0104D008  NVRAM 备份 (0x51000)
0x0107D000  DXE FV (0x600000)，内含 LZMA 段 → 23.6MB
0x01E00000  Recovery (0x100000)
0x01F00000  FactoryCopy (0x100000)
```

DXE LZMA 段：section @ SPI 0x0107D09C，GUID `EE4E5898-3914-4259-9D6E-DC7BD79403CF`，
dataoffset 0x14，LZMA1 props `5D 00 00 00 01`（dict 16MB），解压后 0x1680080。
python `lzma.FORMAT_ALONE` 会失败，用 7-Zip：`7z x dxe.lzma`。
