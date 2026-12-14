<div align="center">

# evrit-to-kindle

**Create personal, DRM-free backups of your own [e-vrit / עברית](https://www.e-vrit.co.il) library — as standard EPUB and MP3.**

No rooted phone, no Frida, no jailbreak. Pure API + offline decryption.

`Python 3.11+` · `GPL-3.0` · **Research & educational use only**

</div>

---

> [!WARNING]
> ### Disclaimer — Research & Educational Purposes Only
>
> This project is published **strictly for security research, reverse-engineering education, and
> personal interoperability** — i.e. letting a person read books **they have lawfully purchased** on
> a device or app of their choice.
>
> - It is provided **“AS IS”, without warranty of any kind.** See [LICENSE](LICENSE).
> - The authors and contributors **accept no responsibility or liability whatsoever** for any use or
>   misuse of this software, or for any consequences arising from it.
> - **You alone are responsible** for ensuring your use complies with all applicable laws (including
>   copyright and anti-circumvention statutes) and with the e-vrit Terms of Service.
> - This project is **not affiliated with, authorized by, or endorsed by** e-vrit, Yedioth Books, or
>   any rights holder. All trademarks belong to their respective owners.
> - **Do not** use it to pirate, share, or redistribute copyrighted works or decrypted files. If you
>   value a book, buy it.
>
> By using this software you acknowledge and accept sole responsibility for your actions.

---

## Contents

- [Overview](#overview)
- [Background](#background)
- [How it works](#how-it-works)
- [Requirements](#requirements)
- [Tests](#tests)
- [Authentication](#authentication)
- [Usage](#usage)
- [Output](#output)
- [Reading your books](#reading-your-books)
- [Limitations](#limitations)
- [Project structure](#project-structure)
- [License & credits](#license--credits)

## Overview

`evrit-to-kindle` authenticates to the e-vrit API, downloads books from **your own account**, and
decrypts them locally into clean, standard files:

- 📖 **eBooks → EPUB** — chapters decrypted, embedded fonts de-obfuscated, a fully standards-compliant
  EPUB with no residual DRM.
- 🎧 **Audiobooks → MP3** — per-chapter, decrypted and playable anywhere.
- 🌍 **Hebrew / RTL preserved** — right-to-left page progression and language metadata are kept intact,
  with an optional hardening pass for minimalist readers.

Everything runs locally. The only network calls are to e-vrit's own API and its Firebase backend —
the same endpoints the official app uses.

## Background

The original [gkpln3/evrit-to-kindle](https://github.com/gkpln3/evrit-to-kindle) (2022) required a
**rooted Android device** and a **Frida** hook to dump decrypted chapters from memory. That approach
no longer works: the app changed its cipher, added code obfuscation, and introduced root detection.

This revival reimplements the flow **entirely over the API with offline decryption** — no device, no
instrumentation. Because the content is encrypted **server-side**, a token from **either the iOS or
Android app** works identically.

## How it works

Reverse-engineered from the Android app **v11.9.1**. Each book arrives as a standard EPUB whose
chapter `xhtml` files are individually encrypted:

```
key    = SHA256( bookToken + deviceSerial + rosetaKey )[:32]   # 32 hex chars used as 16 ASCII bytes → AES-128
cipher = AES-128-CBC + PKCS7, fixed IV
```

| Input          | Source                                                                                     |
| -------------- | ------------------------------------------------------------------------------------------ |
| `bookToken`    | Per-book, returned by `POST /api/book/GetBook` (requires your auth token).                  |
| `deviceSerial` | Your device's `DeviceSerialNum` (present as a claim in your JWT).                           |
| `rosetaKey`    | A **global** salt the app fetches anonymously from Firebase (Firestore `roseta`, version 1). |

Embedded fonts use standard **IDPF-2008 obfuscation** (SHA-1 of the OPF identifier); the tool
de-obfuscates them and removes `META-INF/encryption.xml`, yielding a 100 % standard EPUB.

**Audiobooks** use `POST /api/book/GetAudioBook`, which returns signed per-chapter MP3 URLs. Each file
is whole-file AES-CBC encrypted with
`key = SHA256(audioToken + reverse(productId) + contentIdPrefix + rosetaKey)[:32]`.

## Requirements

- [uv](https://docs.astral.sh/uv/) — installs Python 3.11+ and the one dependency ([`pycryptodome`](https://pypi.org/project/pycryptodome/))
- *(optional)* [Calibre](https://calibre-ebook.com/) — only for `--azw3` conversion

```bash
uv sync
```

## Tests

Offline round-trip of decryption and token handling. No login, no download:

```bash
uv run python test_evrit_backup.py
```

## Authentication

Choose whichever is most convenient; **credential login is recommended.**

### 1. Credentials (recommended — no phone required)

Log in with your e-vrit email and password. The tool caches only the returned **refresh token**
(never your password) in `~/.evrit_backup_auth.json` (mode `600`) and silently refreshes it on later
runs.

```bash
export EVRIT_PASSWORD='...'          # or omit to be prompted; never passed as a CLI argument
uv run evrit_backup.py --email you@example.com --device <YourDeviceSerialNum> --out evrit-backup
```

Reuse **your phone's** `DeviceSerialNum` (the `DeviceSerialNum` claim in your JWT) so you don't
register a new device — e-vrit enforces a per-account device limit.

**No serial handy?** Generate and pin a throwaway one:

```bash
uv run evrit_backup.py --email you@example.com --random-device --out evrit-backup
```

`--random-device` creates a random UUID serial, **pins it to the auth cache, and reuses it forever**
(registering exactly one device, never rotating). The serial is arbitrary — any value works as long
as it is used consistently for login → download → decrypt, which the tool guarantees. Delete the
cache file to rotate it.

**List existing devices** to reuse an already-registered serial (and check your device count):

```bash
uv run evrit_backup.py --token 'Bearer eyJ...' --list-devices
#   331E866D-...  |  My iPhone  |  iPhone16,2  |  created 2026-05-30  |  enabled=True
uv run evrit_backup.py --email you@example.com --device 331E866D-... --out evrit-backup
```

### 2. Bearer token

```bash
uv run evrit_backup.py --token 'Bearer eyJ...' --device <serial>   # --device optional if present in the JWT
```

### 3. HAR capture

```bash
uv run evrit_backup.py --har evrit.har --out evrit-backup
```

Reads the token and serial from any captured request. Access tokens are short-lived (~1 h);
credential mode avoids re-exporting.

## Usage

```bash
uv run evrit_backup.py --email you@example.com --device <serial> [options]
```

`uv run` uses the project environment created by `uv sync`.

| Option            | Description                                                              |
| ----------------- | ------------------------------------------------------------------------ |
| *(default)*       | Download and decrypt all eBooks to EPUB.                                  |
| `--audio`         | Also back up audiobooks (decrypted MP3s per chapter).                     |
| `--fix-rtl`       | Inject `dir="rtl"` into chapters for minimalist e-ink readers.            |
| `--azw3`          | Also convert each EPUB to AZW3 (requires Calibre's `ebook-convert`).      |
| `--only 1,2,3`    | Restrict to specific product IDs.                                        |
| `--list`          | List your shelf without downloading.                                     |
| `--list-devices`  | List registered devices (with serials) and exit.                         |
| `--random-device` | Generate and pin a random device serial when none is known.              |
| `--relogin`       | Ignore cached tokens and authenticate fresh.                             |
| `--out DIR`       | Output directory (default: `evrit-backup`).                              |

## Output

```
evrit-backup/
├── shelf.json                       # full library metadata
├── <id> - <title>.epub              # one clean EPUB per book
├── audiobooks/
│   └── <id> - <title>/
│       └── NNN - <chapter>.mp3       # with --audio
└── manifest.json                    # per-book result summary
```

## Reading your books

The output is standard EPUB, so it works nearly everywhere. Notes for Hebrew (RTL):

- **Amazon Kindle** — modern Kindle accepts EPUB directly (Send to Kindle / email). RTL and
  `dc:language=he-IL` are preserved; add `--fix-rtl` for readers that ignore spine/CSS direction, or
  use `--azw3` if you prefer AZW3.
- **KOReader devices (recommended for Hebrew)** — Kobo, Onyx Boox, PocketBook, etc. running
  [KOReader](https://koreader.rocks/) provide the best Hebrew RTL/BiDi rendering, and read these EPUBs
  (including embedded fonts) with zero extra setup.
- **Xteink X3 / X4 (CrossPoint firmware)** — the open-source
  [CrossPoint Reader](https://github.com/crosspoint-reader/crosspoint-reader) supports RTL and Hebrew
  UI (v1.4+). Hebrew glyphs are not built in on these ESP32 devices; add a Hebrew `.cpfont` via the
  font builder and copy your `--fix-rtl` EPUBs to the SD card.

## Limitations

- **PDFs** (`IsPdfFile`) use a different password scheme and are not yet handled.
- Access tokens live ~1 h; the cached refresh token renews them automatically.
- Login sends the password as the app does (not hashed) over TLS, and the certificate is verified.
  The tool reads it only from `EVRIT_PASSWORD` or a hidden prompt, never from `argv`, and caches
  only tokens (mode `600`).

## Project structure

```
evrit_backup.py        # the tool (single file, stdlib + pycryptodome)
test_evrit_backup.py   # offline decrypt / token checks
pyproject.toml         # uv project
uv.lock
legacy/                # original Frida loader.py + hook.js, kept for reference
LICENSE                # GPL-3.0
```

## License & credits

Released under the [GNU GPL v3](LICENSE). A revival of
[gkpln3/evrit-to-kindle](https://github.com/gkpln3/evrit-to-kindle).
