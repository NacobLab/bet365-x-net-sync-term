# x-net-sync-term Header Analysis

Base64-encoded, AES-128-CTR encrypted payload containing browser fingerprints,
session telemetry, and bot-detection flags. Generated inside a custom JS VM.

## Production Flow

The `xcftr` custom event triggers `func_66024` which:
1. Collects 20+ browser fingerprints (UA, plugins, canvas, audio, WebGL, etc.)
2. Serializes everything into a TLV binary string (`func_29872`)
3. Generates a 16-byte IV via FNV-1a hash of the payload (`func_26601`)
4. Encrypts with AES-128-CTR (`func_26817`)
5. Prepends version header + server-side token (SST)
6. Base64-encodes and dispatches back as `CustomEvent("xcft" + id)`

The network layer reads `.detail` and sets it as the `x-net-sync-term` header.

## Wire Format

```
Offset  Size    Content
0-1     2       0x03 0x33 (version 3.51)
2-3     2       0x00 0x04 (format = AES-128-CTR)
4       N       SST blob (from atob(WebsiteConfig.SST), ~188 bytes)
4+N     16      IV (AES counter nonce)
4+N+16  rest    AES-CTR ciphertext
```

## AES-128-CTR Key

Hardcoded 128-bit key from `func_25321`:

```
2D 43 59 0C  22 38 4E 5A  7B EA 2D 43  59 0C 22 38
```

AES lookup tables (S-box, T-tables, Rcon) are stored XOR'd with `0x7F` in the
bytecode. `func_24405` recovers standard AES values at runtime. This means
Node.js `crypto.createDecipheriv('aes-128-ctr', key, iv)` works directly.

## IV Generation (func_26601)

Runs `func_24889` (modified FNV-1a) 4 times on the payload data, producing
4 x 32-bit hashes = 16 bytes. Each hash is negated before extracting bytes.

```
hash_init = 2166136261 (FNV offset basis)
for each byte b:
    hash ^= lookup[b]
    hash += (hash<<1) + (hash<<4) + (hash<<7) + (hash<<8) + (hash<<24)
hash >>>= 0
```

## TLV Payload Format

`func_29872` serializes collected data as repeated TLV entries:

```
[key_len:1][key:key_len][val_len_lo:1][val_len_hi:1][value:val_len]
```

### Fields

| Key  | Description                              |
|------|------------------------------------------|
| `a`  | Protocol version                         |
| `b`  | Fingerprint flags bitmask                |
| `c`  | Page path                                |
| `d`  | Timestamp (ms epoch, LE)                 |
| `e`  | User agent                               |
| `p`  | Page hash                                |
| `h`  | Request sequence counter                 |
| `i`  | Client IP (from WebRTC/STUN)             |
| `j`  | Script/VM version                        |
| `k`  | Hostname                                 |
| `n`  | Referrer                                 |
| `o`  | Session age (seconds)                    |
| `q`  | Bot detection result                     |
| `r`  | Automation detection result              |
| `s`  | Session ID                               |
| `t`  | Timezone offset (minutes)                |
| `v`  | Connection type                          |
| `w`  | Client timing hash                       |
| `z`  | Timezone name                            |
| `f`  | Nested fingerprint sub-fields (see below)|
| `aa` | Login state flag                         |

### Nested `f` Sub-fields

| Key    | Description                        |
|--------|------------------------------------|
| `i_u`  | Update counter                     |
| `i_r`  | Request flags                      |
| `i_tf` | toString fingerprint               |
| `i_bt` | Bot type flags                     |
| `i_cl` | Client class                       |
| `i_ps` | Platform signature hash            |
| `uqid` | Unique device ID (cookie)          |
| `ua`   | User agent (duplicate)             |
| `il`   | Is logged in                       |
| `d`    | Domain                             |
| `i_au` | Automation flag                    |
| `i_pl` | Plugin count class                 |
| `mv`   | Module version                     |
| `i_hp` | Hardware profile hash              |
| `i_kl` | Keyboard layout hash               |
| `i_ws` | WebSocket flag                     |

## Bot Detection Checks

| Function     | Target                                          |
|--------------|-------------------------------------------------|
| `func_45566` | Puppeteer stack traces, chrome extensions        |
| `func_41229` | DuckDuckGo, MiuiBrowser, QBWebViewType          |
| `func_49492` | `navigator.webdriver`                            |
| `func_49250` | HeadlessChrome, Electron                         |
| `func_48535` | `Function.prototype.toString` tampering          |
| `func_45193` | Android + TouchEvent mismatch                    |
| `func_45828` | Chrome/Win8 media codec anomaly                  |
| `func_46608` | Timezone vs location mismatch                    |
| `func_47591` | Plugin count consistency                         |
| `func_48144` | hardwareConcurrency/deviceMemory anomalies       |
| `func_50391` | `userAgentData` vs UA string mismatch            |
| `func_43711` | DOM property descriptor overrides                |
| `func_54610` | `Function.prototype.toString` integrity          |
| `func_33677` | WebRTC STUN local IP leak                        |
| `func_52264` | `matchMedia("(pointer: none)")`                  |

## Decrypting

```bash
node decrypt-header.js <file-with-base64-value>
```

Auto-detects SST length by brute-force, decrypts, and parses TLV fields.
