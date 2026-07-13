# evrit-to-kindle (revived)

Back up and decrypt **your own** purchased [e-vrit / עברית](https://www.e-vrit.co.il) books to
clean, standard **EPUB** (and audiobooks to **MP3**) — no rooted phone, no Frida, no jailbreak.

> Personal use only: this format-shifts books **you paid for** to devices you own.
> If you like a book, buy it. Don't pirate.

## What changed from the original

The original project (2022) pulled the encrypted EPUBs off a **rooted Android** device and
decrypted them in-memory with a **Frida** hook. That approach is dead: the app switched ciphers,
added heavy obfuscation, and added root detection.

This revival talks to e-vrit's API directly and decrypts **offline**. It works with a token from
**either the iOS or the Android app** — the encryption is done server-side, so the client platform
doesn't matter.

## How it works (reverse-engineered from app v11.9.1)

Each book is delivered as a normal EPUB whose chapter `xhtml` files are individually encrypted:

```
aes_key = SHA256(bookToken + deviceSerial + rosetaKey)[:32]      # 32 hex chars, used as 16 ASCII bytes → AES-128
cipher  = AES-128-CBC / PKCS7, fixed IV
```

- **bookToken** — per-book, returned by `POST /api/book/GetBook` (needs your auth token).
- **deviceSerial** — your device's `DeviceSerialNum` (read from your JWT).
- **rosetaKey** — a **global** salt the app fetches anonymously from its Firebase (Firestore
  collection `roseta`, key version `"1"`). The tool fetches it the same way.

Embedded fonts use standard **IDPF-2008 font obfuscation** (SHA-1 of the OPF id). The tool
de-obfuscates them and drops `META-INF/encryption.xml`, so the output is a 100% standard EPUB.

Audiobooks: `POST /api/book/GetAudioBook` returns signed CloudFront MP3s per chapter, each
whole-file AES-CBC with `key = SHA256(audioToken + reverse(productId) + contentIdPrefix + rosetaKey)[:32]`.

## Authentication

Three ways to authenticate, in order of convenience:

1. **Credentials (recommended, no phone at all).** Log in with your e-vrit email + password;
   the tool stores the returned **refresh token** (not your password) in `~/.evrit_backup_auth.json`
   and silently refreshes on later runs.
   ```bash
   export EVRIT_PASSWORD='...'            # or omit and you'll be prompted (never passed on the CLI)
   python3 evrit_backup.py --email you@example.com --device <YourDeviceSerialNum> --out evrit-backup
   ```
   Reuse **your phone's** `DeviceSerialNum` via `--device` so you don't register a new device (e-vrit
   caps devices per account). It's the `DeviceSerialNum` claim in your JWT.

   No phone serial handy? Use `--random-device` — it generates a random UUID serial, **pins it to the
   auth cache, and reuses it forever** (so it registers exactly one device, never rotates). The device
   serial is arbitrary: any value works as long as it's used consistently for login → download → decrypt,
   which the tool guarantees. To rotate it, delete the auth-cache file.
   ```bash
   python3 evrit_backup.py --email you@example.com --random-device --out evrit-backup
   ```

   **Don't know your serial?** Once authenticated, list every device registered to your account and
   reuse one — no new registration, and it shows how close you are to the device cap:
   ```bash
   python3 evrit_backup.py --token 'Bearer eyJ...' --list-devices
   # 3 registered device(s):
   #   331E866D-...  |  Dvir iPhone  |  iPhone16,2  |  created 2026-05-30  |  enabled=True
   # then reuse one:
   python3 evrit_backup.py --email you@example.com --device 331E866D-... --out evrit-backup
   ```
2. **Bearer token:** `--token 'Bearer eyJ...'` (+ `--device` if it's not in the JWT).
3. **HAR capture:** `--har evrit.har` — reads the token + serial from any captured request. Token is
   short-lived (~1h); re-export when it expires. Credentials mode avoids this entirely.

## Usage

```bash
pip install -r requirements.txt          # pycryptodome

python3 evrit_backup.py --email you@example.com --device <serial> --out evrit-backup   # all ebooks -> EPUB
python3 evrit_backup.py --email you@example.com --device <serial> --fix-rtl            # + dir="rtl" (basic e-ink)
python3 evrit_backup.py --email you@example.com --device <serial> --audio              # + audiobooks -> MP3
python3 evrit_backup.py --email you@example.com --device <serial> --azw3               # + .azw3 (needs Calibre)
python3 evrit_backup.py --email you@example.com --device <serial> --list               # just list your shelf
python3 evrit_backup.py --email you@example.com --device <serial> --only 39816,22182   # specific books
python3 evrit_backup.py --email you@example.com --device <serial> --relogin            # ignore cache, log in fresh
```

Output: `shelf.json` (full library metadata), one `<id> - <title>.epub` per book,
`audiobooks/<id> - <title>/NNN - <chapter>.mp3`, and a `manifest.json`.

**Kindle:** modern Kindle accepts EPUB directly (Send to Kindle / email). RTL Hebrew is preserved
(`page-progression-direction="rtl"`, `dc:language=he-IL`). Use `--fix-rtl` for readers that ignore
the spine/CSS direction. `--azw3` if you prefer AZW3.

## Notes / limits

- Login (`POST /api/user/LoginUser`) sends the password in plaintext over TLS — same as the app. The
  tool reads it from `EVRIT_PASSWORD` or a hidden prompt, never from argv, and only caches the returned
  tokens (0600). Access tokens are ~1h; the cached refresh token renews them automatically.
- PDFs (`IsPdfFile`) use a different password scheme and aren't handled yet.
- `legacy/` keeps the original Frida `loader.py` + `hook.js` for reference.

## Credits

Revival of [gkpln3/evrit-to-kindle](https://github.com/gkpln3/evrit-to-kindle). Original MIT license retained.
