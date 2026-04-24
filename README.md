# bet365 `x-net-sync-term` Header — Decrypt & Analyze

> **For educational and research purposes only.** This project exists to study bet365's `x-net-sync-term` header encryption mechanism. Do not use it for any activity that violates bet365's Terms of Service.
>
> **Verified working as of April 25, 2026.**

> **This is a free version** published on GitHub.

---

## Contact & DMCA

If you are a representative of **bet365** (or any other rightsholder) and believe this repository infringes on your intellectual property, please contact me directly and I will take it down immediately — no legal process needed.

I respect intellectual property rights and will comply with any legitimate takedown request promptly.

---

## What is `x-net-sync-term`?

The `x-net-sync-term` header is sent by bet365's web client on every API request. It contains an **AES-128-CTR encrypted payload** with browser/device fingerprint data, session telemetry, timing info, and bot-detection flags — all generated inside a custom JavaScript VM embedded in the page.

This toolset provides:
- A **decryptor** for captured header values
- A **deobfuscator** for the VM script (Babel-based)
- A **disassembler** and **decompiler** for the VM bytecode

---

## How the Encryption Works

The header uses **AES-128-CTR** with a hardcoded 128-bit key and a payload-derived IV. Here's the full pipeline:

### Encryption Pipeline (inside the VM)

```
Browser fingerprints (20+ checks)
    │
    ▼
TLV serialization (func_29872)
    │
    ▼
Generate 16-byte IV via FNV-1a hash (func_26601)
    │
    ▼
AES-128-CTR encrypt (func_26817)
    │
    ▼
Prepend version header + SST blob
    │
    ▼
Base64 encode
    │
    ▼
Final header value
```

### Wire Format

```
Offset  Size    Content
0-1     2       0x03 0x33 (version)
2-3     2       0x00 0x04 (format = AES-128-CTR)
4       N       SST blob (from WebsiteConfig.SST, ~188 bytes)
4+N     16      IV (AES counter nonce)
4+N+16  rest    AES-CTR ciphertext
```

### Key Details

| Component | Detail |
|---|---|
| **Cipher** | AES-128-CTR |
| **Key** | `2D43590C 22384E5A 7BEA2D43 590C2238` (hardcoded in bytecode) |
| **IV** | 16 bytes derived from FNV-1a hash of the payload |
| **Payload** | Custom TLV format: `[keyLen:1][key][valLenLo:1][valLenHi:1][value]` |
| **SST** | Server-side token from `WebsiteConfig.SST` (opaque passthrough) |
| **AES tables** | Standard AES, stored XOR'd with `0x7F` in bytecode as obfuscation |

---

## Decrypted Payload Fields

When you decrypt the header, you get a TLV-encoded binary payload with these fields:

### Top-level Fields

| Key | Description |
|---|---|
| `a` | Protocol version |
| `b` | Fingerprint flags bitmask |
| `c` | Page path |
| `d` | Timestamp (ms epoch, LE) |
| `e` | User agent |
| `p` | Page hash |
| `h` | Request sequence counter |
| `i` | Client IP (WebRTC/STUN) |
| `j` | Script/VM version |
| `k` | Hostname |
| `n` | Referrer |
| `o` | Session age (seconds) |
| `q` | Bot detection result |
| `r` | Automation detection result |
| `s` | Session ID |
| `t` | Timezone offset (minutes) |
| `v` | Connection type |
| `w` | Client timing hash |
| `z` | Timezone name |
| `f` | Nested fingerprint sub-fields |
| `aa` | Login state flag |

### Nested `f` Sub-fields

| Key | Description |
|---|---|
| `i_u` | Update counter |
| `i_r` | Request flags |
| `i_tf` | toString fingerprint |
| `i_bt` | Bot type flags |
| `i_cl` | Client class |
| `i_ps` | Platform signature hash |
| `uqid` | Unique device ID (cookie) |
| `ua` | User agent |
| `il` | Is logged in |
| `d` | Domain |
| `i_au` | Automation flag |
| `i_pl` | Plugin count class |
| `mv` | Module version |
| `i_hp` | Hardware profile hash |
| `i_kl` | Keyboard layout hash |
| `i_ws` | WebSocket flag |

---

## Bot Detection Checks

The VM runs 20+ fingerprint/bot detection routines before encrypting:

| Function | What it Detects |
|---|---|
| `func_45566` | Puppeteer stack traces, chrome extensions |
| `func_41229` | DuckDuckGo, MiuiBrowser, QBWebViewType |
| `func_49492` | `navigator.webdriver` (headless Chrome/Selenium) |
| `func_49250` | HeadlessChrome, Electron |
| `func_48535` | `Function.prototype.toString` tampering |
| `func_45193` | Android + TouchEvent mismatch |
| `func_46608` | Timezone vs location mismatch |
| `func_47591` | Plugin count consistency |
| `func_48144` | hardwareConcurrency/deviceMemory anomalies |
| `func_50391` | `userAgentData` vs UA string mismatch |
| `func_43711` | DOM property descriptor overrides |
| `func_33677` | WebRTC STUN local IP leak |
| `func_52264` | `matchMedia("(pointer: none)")` |

---

## Usage

### Install

```bash
git clone https://github.com/YOUR_USERNAME/bet365-x-net-sync-term.git
cd bet365-x-net-sync-term
npm install
```

### Decrypt a captured header

```bash
echo "BASE64_HEADER_VALUE" > captured.txt
node decrypt-header.js captured.txt
```

Output:

```
version: 3.51  format: 4  sst: 188 bytes  iv: a1b2c3d4e5f6...
plaintext: 847 bytes

  a    (  1)  1
  b    (  4)  0x0e06f941
  c    (  5)  #/HO/
  e    (117)  Mozilla/5.0 ...
  q    (  1)  0x00
  r    (  1)  0x00
  f    (346)  ...

  -- nested f sub-fields --
    i_bt   (  1)  0x00
    i_cl   (  1)  0x03
    ...
```

### Deobfuscate the VM script

```bash
node deobfuscate.js script.js script.deobfuscated.js
```

### Disassemble bytecode

```bash
node disassembler.js script.deobfuscated.js bytecode.asm
```

### Decompile to pseudocode

```bash
node decompiler.js script.deobfuscated.js pseudocode.js
```

---

## Project Structure

```
bet365-x-net-sync-term/
├── decrypt-header.js   ← Decrypts x-net-sync-term values (AES-128-CTR)
├── deobfuscate.js      ← Babel deobfuscator for the VM script
├── disassembler.js     ← VM bytecode → assembly listing
├── decompiler.js       ← VM bytecode → pseudocode
├── analysis.md         ← Full technical writeup
├── script.js           ← Target VM script (not included)
├── package.json
└── .gitignore
```

---

## License

MIT

> **Educational use only.** This project is intended for learning about browser fingerprinting and header encryption mechanisms. The authors do not endorse or encourage any activity that violates bet365's Terms of Service.
