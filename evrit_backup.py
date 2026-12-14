#!/usr/bin/env python3
"""
evrit_backup.py — back up and decrypt your e-vrit (עברית) library to clean, Kindle-ready EPUB.

Research / educational use only. Provided AS IS, without warranty; the authors accept no
liability for any use or misuse. Intended solely for personal interoperability — decrypting
books YOU lawfully purchased, for format-shifting to your own devices. You alone are
responsible for compliance with applicable law and the e-vrit Terms of Service. Not
affiliated with e-vrit / Yedioth Books. Don't pirate; if you value a book, buy it. See README.

Pipeline (no rooted phone / Frida needed — pure API):
  1. Authenticate with email (cached refresh token), a bearer token, or a HAR capture.
  2. Fetch the global 'roseta' key from the app's Firebase (anonymous, same call the app makes).
  3. List your purchased books (also saved as shelf.json).
  4. Per ebook: BookDownloadRequest -> ContentID+GUID, then GetBook -> base64 EPUB + per-book token.
  5. Decrypt the AES-CBC chapters, de-obfuscate the IDPF fonts, drop META-INF/encryption.xml.
  6. Write a clean EPUB. (Optional: --azw3 converts via Calibre's ebook-convert if installed.)

Decryption (reverse-engineered from app v11.9.1, key version "1"):
  aes_key = SHA256(bookToken + deviceSerial + rosetaKey)[:32]  (32 hex chars as ASCII = AES-128)
  AES/CBC/PKCS7 with a fixed IV. Fonts use standard IDPF-2008 obfuscation (SHA1 of the OPF id).
"""
import argparse, base64, getpass, hashlib, io, json, os, re, shutil, subprocess, sys, time, urllib.error, urllib.request, uuid, zipfile

from Crypto.Cipher import AES
from Crypto.Util.Padding import unpad

API = "https://api.e-vrit.co.il/api/"
FB_API_KEY = "AIzaSyC0eFGRwq2PoAlF758t8viVYMZBIkAqRZE"   # from APK resources (evrit-fff8f)
FB_PROJECT = "evrit-fff8f"
IV = bytes([114, 32, 64, 18, 26, 3, 233, 34, 217, 193, 27, 34, 0, 141, 21, 4])


def _http(url, data=None, headers=None):
    req = urllib.request.Request(
        url, data=data, headers=headers or {}, method="POST" if data is not None else "GET")
    try:
        with urllib.request.urlopen(req, timeout=120) as resp:
            return resp.read()
    except urllib.error.HTTPError as e:
        try:
            return e.read()
        finally:
            e.close()


def api(path, body, token=None):
    headers = {"Content-Type": "application/json"}
    if token:
        headers["Authorization"] = token
    raw = _http(API + path, json.dumps(body).encode(), headers)
    for dec in (lambda r: json.loads(base64.b64decode(r)), json.loads):
        try:
            return dec(raw)
        except Exception:
            pass
    return {"__raw__": raw[:300].decode("utf-8", "replace")}


def get_roseta():
    raw = _http(f"https://identitytoolkit.googleapis.com/v1/accounts:signUp?key={FB_API_KEY}",
                b'{"returnSecureToken":true}', {"Content-Type": "application/json"})
    try:
        tok = json.loads(raw)["idToken"]
    except (json.JSONDecodeError, KeyError, TypeError):
        sys.exit("Firebase sign-up failed: " + raw[:300].decode("utf-8", "replace"))
    raw = _http(f"https://firestore.googleapis.com/v1/projects/{FB_PROJECT}/databases/(default)/documents/roseta",
                headers={"Authorization": "Bearer " + tok})
    try:
        fs = json.loads(raw)
        return fs["documents"][0]["fields"]["key"]["stringValue"]
    except (json.JSONDecodeError, KeyError, IndexError, TypeError):
        sys.exit("Roseta key missing from Firebase response: " + raw[:300].decode("utf-8", "replace"))


def jwt_claims(bearer):
    p = bearer.split(" ", 1)[-1].split(".")[1]; p += "=" * (-len(p) % 4)
    return json.loads(base64.urlsafe_b64decode(p))


NICK = "evrit-backup"
_DEVICE_META = {"DeviceModel": "iPhone", "DeviceBrand": "Apple", "DeviceManufacturer": "Apple", "SamsungSerial": ""}


def _tokens_from(resp):
    """AccessToken/RefreshToken can sit at the top level or under ResponseData — be liberal.
    e-vrit returns them already prefixed with 'Bearer '; strip it so callers hold raw JWTs
    (resolve_auth re-adds a single 'Bearer ' for the header; RefreshLogin wants the raw token)."""
    def _bare(tok):
        return tok.split(" ", 1)[1] if isinstance(tok, str) and tok.lower().startswith("bearer ") else tok
    for holder in (resp, resp.get("ResponseData") if isinstance(resp, dict) else None,
                   resp.get("Tokens") if isinstance(resp, dict) else None):
        if isinstance(holder, dict):
            t = holder.get("Tokens") if isinstance(holder.get("Tokens"), dict) else holder
            if isinstance(t, dict) and t.get("AccessToken"):
                return _bare(t["AccessToken"]), _bare(t.get("RefreshToken"))
    return None, None


def login(email, password, device):
    """POST user/LoginUser with a plaintext password over TLS (the app does the same)."""
    body = {"Login": {"Username": email, "Password": password, "DeviceSerialNum": device, **_DEVICE_META},
            "ApplicationType": "Evrit", "DeviceNickname": NICK, "Version": "12.4", "DeviceModuleID": 8}
    resp = api("user/LoginUser", body)
    return (*_tokens_from(resp), resp)


def _bearer(tok):
    """Ensure exactly one 'Bearer ' prefix (idempotent; None/empty pass through)."""
    if not isinstance(tok, str) or not tok:
        return tok
    return tok if tok.lower().startswith("bearer ") else "Bearer " + tok


def refresh_login(refresh_token, access_token=None):
    """Reproduce the app's refresh request exactly (confirmed against v12.0.0 decompilation).

    The app's RetryInterceptor attaches `Authorization: <accessToken>` to *every* request —
    RefreshLogin included — which our client was omitting (issue #3). It also sends both tokens
    verbatim as the server returns them, i.e. already 'Bearer '-prefixed (issue #1); PR #2 stores
    them bare, so we re-add the prefix to match: prefixed refresh token in the body, prefixed access
    token in the Authorization header."""
    body = {"RefreshToken": _bearer(refresh_token), "DeviceModuleID": 8, "ApplicationType": "Evrit",
            "DeviceNickname": NICK, "Version": "12.4"}
    resp = api("user/RefreshLogin", body, _bearer(access_token))
    return (*_tokens_from(resp), resp)


def _load_cache(path):
    try:
        with open(path, encoding="utf-8") as f:
            return json.load(f)
    except (OSError, json.JSONDecodeError):
        return {}


def _save_cache(path, data):
    """Write tokens as mode 600. Replace via a temp file so a crash can't leave a half-written cache."""
    tmp = path + ".tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump(data, f)
        f.flush()
        os.fsync(f.fileno())
    os.chmod(tmp, 0o600)
    os.replace(tmp, path)


def _device_from_har(har_path):
    if not har_path:
        return None
    try:
        with open(har_path, encoding="utf-8") as f:
            h = json.load(f)
        for e in h["log"]["entries"]:
            for hd in e["request"]["headers"]:
                if hd["name"].lower() == "authorization" and hd["value"].lower().startswith("bearer"):
                    return jwt_claims(hd["value"]).get("DeviceSerialNum")
    except Exception:
        return None


def resolve_auth(args):
    """Return (Bearer token, deviceSerial). Priority: --token > credentials(+cache) > HAR."""
    # 1. explicit token
    if args.token:
        token = args.token if args.token.lower().startswith("bearer") else "Bearer " + args.token
        return token, args.device or jwt_claims(token).get("DeviceSerialNum")

    # 2. credential login (email + password), reusing a cached refresh token when possible
    email = args.email or os.environ.get("EVRIT_EMAIL")
    if email:
        cache = _load_cache(args.auth_cache)
        # Priority: explicit --device > pinned serial from cache > HAR JWT. A cached serial always wins,
        # so --random-device never rotates once one is pinned (rotating serials burns device slots).
        device = args.device or cache.get("device") or _device_from_har(args.har)
        if not device and args.random_device:
            device = str(uuid.uuid4()).upper()
            print(f"generated random device serial {device} — registers ONE new device on your account "
                  f"(uses a device slot). Pinned to {args.auth_cache} and reused on every later run.")
        if not device:
            sys.exit("No device serial. Either --device <your phone's DeviceSerialNum> (reuses your existing "
                     "registration, no new device), or --random-device (generate + pin a throwaway one, "
                     "registers one new device). To rotate a pinned serial, delete the auth-cache file.")
        access = None
        if cache.get("refresh") and cache.get("device") == device and not args.relogin:
            access, refresh, resp = refresh_login(cache["refresh"], cache.get("access"))
            if access:
                print("auth: refreshed token (no password needed)")
        if not access:
            pw = os.environ.get("EVRIT_PASSWORD") or getpass.getpass(f"e-vrit password for {email}: ")
            access, refresh, resp = login(email, pw, device)
            if access:
                print("auth: logged in")
        if not access:
            sys.exit("Login failed. Check email/password/device. Server said: " + str(resp)[:300])
        _save_cache(args.auth_cache, {"device": device, "access": access, "refresh": refresh, "ts": int(time.time())})
        return "Bearer " + access, device

    # 3. HAR bearer token (short-lived; re-export when it expires)
    if args.har:
        with open(args.har, encoding="utf-8") as f:
            h = json.load(f)
        for e in h["log"]["entries"]:
            for hd in e["request"]["headers"]:
                if hd["name"].lower() == "authorization" and hd["value"].lower().startswith("bearer"):
                    return hd["value"], args.device or jwt_claims(hd["value"]).get("DeviceSerialNum")

    sys.exit("No auth. Use --email (credential login), or --token 'Bearer eyJ...', or --har <file>.")


def get_customer_devices(token, device):
    """List the account's registered devices. Each carries SerialNum you can reuse via --device."""
    resp = api("device/GetCustomerDevices", {"Login": {"DeviceSerialNum": device}}, token)
    rd = resp.get("ResponseData")
    return (rd if isinstance(rd, list) else None), resp


# ---------- EPUB decryption ----------

def _opf_unique_id(zin):
    """Return the OPF's unique-identifier value (for IDPF font de-obfuscation), or None."""
    try:
        opf = next(n for n in zin.namelist() if n.lower().endswith(".opf"))
        xml = zin.read(opf).decode("utf-8", "replace")
        uid_attr = re.search(r'unique-identifier="([^"]+)"', xml)
        if not uid_attr:
            return None
        m = re.search(r'<dc:identifier[^>]*\bid="%s"[^>]*>(.*?)</dc:identifier>' % re.escape(uid_attr.group(1)),
                      xml, re.S)
        return m.group(1).strip() if m else None
    except Exception:
        return None


def _idpf_deobfuscate(data, uid):
    key = hashlib.sha1(re.sub(r"[\x20\x09\x0d\x0a]", "", uid).encode("utf-8")).digest()  # 20 bytes
    b = bytearray(data)
    for i in range(min(1040, len(b))):
        b[i] ^= key[i % len(key)]
    return bytes(b)


def _is_aes_encrypted(b):
    s = b.lstrip()
    return not (s[:1] == b"<" or s[:3] == b"\xef\xbb\xbf")  # AES output is random; plaintext xhtml starts with '<'


def _inject_rtl(data):
    """Add dir='rtl' lang='he' to <html> so even minimal readers render Hebrew RTL."""
    try:
        txt = data.decode("utf-8")
    except UnicodeDecodeError:
        return data
    m = re.search(r"<html\b([^>]*)>", txt, re.I)
    if not m or "dir=" in m.group(1).lower():
        return data
    txt = txt[:m.start()] + '<html' + m.group(1) + ' dir="rtl" lang="he">' + txt[m.end():]
    return txt.encode("utf-8")


def decrypt_epub(epub_bytes, book_token, device_id, roseta, fix_rtl=False):
    key = hashlib.sha256((book_token + device_id + roseta).encode()).hexdigest()[:32].encode("ascii")
    with zipfile.ZipFile(io.BytesIO(epub_bytes)) as zin:
        uid = _opf_unique_id(zin)
        obfuscated = set()
        if "META-INF/encryption.xml" in zin.namelist():
            enc = zin.read("META-INF/encryption.xml").decode("utf-8", "replace")
            obfuscated = set(re.findall(r'URI="([^"]+)"', enc))

        names = zin.namelist()
        ordered = (["mimetype"] if "mimetype" in names else []) + [n for n in names if n != "mimetype"]
        out = io.BytesIO()
        stats = {"chapters": 0, "fonts": 0, "kept": 0}
        with zipfile.ZipFile(out, "w") as zout:
            for name in ordered:
                if name == "META-INF/encryption.xml":
                    continue  # nothing stays encrypted -> drop the manifest
                if name.endswith("/"):
                    continue
                data = zin.read(name)
                low = name.lower()
                if low.endswith((".xhtml", ".html", ".htm")) and _is_aes_encrypted(data):
                    try:
                        pt = unpad(AES.new(key, AES.MODE_CBC, IV).decrypt(data), 16)
                        if pt.lstrip()[:1] == b"<" or b"<html" in pt[:300].lower():
                            data = pt
                            stats["chapters"] += 1
                        else:
                            stats["kept"] += 1
                    except Exception:
                        stats["kept"] += 1
                elif name in obfuscated and uid:
                    data = _idpf_deobfuscate(data, uid)
                    stats["fonts"] += 1
                if fix_rtl and low.endswith((".xhtml", ".html", ".htm")) and data.lstrip()[:1] in (b"<", b"\xef"):
                    data = _inject_rtl(data)
                zi = zipfile.ZipInfo(name)
                zout.writestr(zi, data, zipfile.ZIP_STORED if name == "mimetype" else zipfile.ZIP_DEFLATED)
        return out.getvalue(), stats


# ---------- book acquisition ----------

def _sanitize(name):
    return (re.sub(r"[^\w֐-׿ .()\-]", "_", name).strip() or "book")[:80]


def download_book(pid, name, token, device, roseta, fmt=0, fix_rtl=False):
    bdr = api("book/BookDownloadRequest",
              {"ApplicationType": "Evrit", "Version": "12.4", "DeviceModuleID": "8",
               "Login": {"DeviceSerialNum": device}, "ProductID": pid, "ProductFormat": fmt}, token)
    rd = bdr.get("ResponseData")
    if not isinstance(rd, dict) or not rd.get("ContentId"):
        return None, "BookDownloadRequest failed: " + str(bdr)[:140]
    login = {"DeviceSerialNum": device, "DeviceModel": "Pixel 7", "DeviceBrand": "google",
             "DeviceManufacturer": "Google", "SamsungSerial": ""}
    gb = api("book/GetBook",
             {"Login": login, "DeviceModuleID": "8", "ApplicationType": "Evrit",
              "ContentID": rd["ContentId"], "Version": "12.4", "GUID": rd.get("GUID"), "ProductFormat": fmt}, token)
    grd = gb.get("ResponseData")
    if not isinstance(grd, dict) or not grd.get("Book"):
        return None, "GetBook failed: " + str(gb.get("ResponseData") or gb)[:140]
    epub = base64.b64decode(grd["Book"])
    clean, stats = decrypt_epub(epub, grd["Token"], device, roseta, fix_rtl=fix_rtl)
    return clean, stats


def download_audiobook(pid, name, token, device, roseta, outdir):
    """Fetch an audiobook: signed CloudFront MP3s per chapter, each whole-file AES-CBC.
    key = SHA256(audioToken + reverse(productId) + contentIdPrefix + roseta)[:32]."""
    bdr = api("book/BookDownloadRequest",
              {"ApplicationType": "Evrit", "Version": "12.4", "DeviceModuleID": "8",
               "Login": {"DeviceSerialNum": device}, "ProductID": pid, "ProductFormat": 1}, token)
    rd = bdr.get("ResponseData")
    if not isinstance(rd, dict) or not rd.get("ContentId"):
        return None, "BookDownloadRequest failed: " + str(bdr)[:140]
    cid, guid = rd["ContentId"], rd.get("GUID")
    ab = api("book/GetAudioBook",
             {"DeviceModuleID": "8", "GUID": guid, "ApplicationType": "Evrit",
              "Login": {"DeviceSerialNum": device}, "Version": "12.4", "ContentID": cid}, token)
    ard = ab.get("ResponseData")
    if not isinstance(ard, dict) or not ard.get("Chapters"):
        return None, "GetAudioBook failed: " + str(ard or ab)[:140]
    key = hashlib.sha256((ard["Token"] + str(pid)[::-1] + cid.split("-")[0] + roseta).encode()).hexdigest()[:32].encode("ascii")
    bookdir = os.path.join(outdir, f"{pid} - {_sanitize(name)}")
    os.makedirs(bookdir, exist_ok=True)
    n = 0
    for ch in ard["Chapters"]:
        enc = _http(ch["Link"])
        pt = AES.new(key, AES.MODE_CBC, IV).decrypt(enc)
        try:
            pt = unpad(pt, 16)
        except Exception:
            pass
        num = ch.get("Chapter", n + 1)
        mp3 = os.path.join(bookdir, f"{num:03d} - {_sanitize(ch.get('Name') or 'chapter')}.mp3")
        with open(mp3, "wb") as f:
            f.write(pt)
        n += 1
    return bookdir, {"chapters": n}


def to_azw3(epub_path):
    conv = shutil.which("ebook-convert")
    mac = "/Applications/calibre.app/Contents/MacOS/ebook-convert"
    if not conv and os.path.exists(mac):
        conv = mac
    if not conv:
        return None
    azw3 = os.path.splitext(epub_path)[0] + ".azw3"
    try:
        subprocess.run([conv, epub_path, azw3], check=True, capture_output=True)
    except (OSError, subprocess.CalledProcessError):
        return None
    return azw3


def main():
    ap = argparse.ArgumentParser(description="Back up & decrypt your e-vrit library to clean EPUB.")
    ap.add_argument("--email", help="e-vrit account email (credential login; password via EVRIT_PASSWORD env or prompt)")
    ap.add_argument("--auth-cache", default=os.path.expanduser("~/.evrit_backup_auth.json"),
                    help="where to cache tokens so later runs refresh instead of re-login")
    ap.add_argument("--relogin", action="store_true", help="ignore cached tokens and log in fresh")
    ap.add_argument("--har", help="HAR capture containing an Authorization: Bearer header (alternative to --email)")
    ap.add_argument("--token", help="Bearer token (overrides --har/--email)")
    ap.add_argument("--device", help="DeviceSerialNum (default: cached / from JWT; reuse your phone's to avoid a new device)")
    ap.add_argument("--random-device", action="store_true",
                    help="generate + pin a random UUID serial when none is known (registers ONE new device, then reused)")
    ap.add_argument("--out", default="evrit-backup", help="output directory (default: ./evrit-backup)")
    ap.add_argument("--only", help="comma-separated ProductIDs to fetch (default: all ebooks)")
    ap.add_argument("--azw3", action="store_true", help="also convert to .azw3 (needs Calibre's ebook-convert)")
    ap.add_argument("--audio", action="store_true", help="also back up audiobooks (decrypted MP3s per chapter)")
    ap.add_argument("--fix-rtl", action="store_true", help="inject dir='rtl' into chapters for basic e-ink readers")
    ap.add_argument("--list", action="store_true", help="just list the shelf; don't download")
    ap.add_argument("--list-devices", action="store_true",
                    help="list your account's registered devices (with serials to reuse via --device) and exit")
    args = ap.parse_args()

    token, device = resolve_auth(args)
    if not device:
        sys.exit("No device serial resolved. Pass --device <DeviceSerialNum>.")

    if args.list_devices:
        devices, resp = get_customer_devices(token, device)
        if devices is None:
            sys.exit("Couldn't list devices: " + str(resp)[:200])
        print(f"{len(devices)} registered device(s) on this account:\n")
        for d in devices:
            print(f"  {d.get('SerialNum')}  |  {d.get('DeviceNickName') or '-'}  |  "
                  f"{d.get('DeviceModel') or '-'}  |  created {str(d.get('DateCreated'))[:10]}  |  "
                  f"enabled={d.get('IsEnabled')}")
        print("\nReuse any serial above with --device <SerialNum> — no new device is registered.")
        return

    os.makedirs(args.out, exist_ok=True)
    print(f"device: {device}")

    shelf = api("book/GetPurchasedBooks",
                {"Login": {"DeviceSerialNum": device}, "DeviceModuleID": "8", "IsFixedLayout": False,
                 "ApplicationType": "Evrit", "ExcludeIDs": []}, token)
    books = (shelf.get("ResponseData") or {}).get("ActiveBooks") or []
    if not books:
        sys.exit("No books returned (token expired? re-export the HAR). Response: " + str(shelf)[:200])
    with open(os.path.join(args.out, "shelf.json"), "w", encoding="utf-8") as f:
        json.dump(shelf, f, ensure_ascii=False, indent=1)
    print(f"shelf: {len(books)} books -> {args.out}/shelf.json")

    only = {int(x) for x in args.only.split(",")} if args.only else None
    ebooks, audiobooks, skipped = [], [], []
    for b in books:
        d = b.get("DigitalBookDetails") or {}
        pid = b["ProductID"]
        if only and pid not in only:
            continue
        if b.get("AudioBookDetails"):
            audiobooks.append(b)
        if not d or not d.get("AndroidContentID"):
            if not b.get("AudioBookDetails"):
                skipped.append((pid, b.get("Name"), "no ebook"))
            continue
        if d.get("IsPdfFile"):
            skipped.append((pid, b.get("Name"), "PDF (not handled)")); continue
        ebooks.append(b)

    if args.list:
        for b in ebooks:
            print(f"  {b['ProductID']:>6}  {b.get('Name')}  [ebook]")
        for b in audiobooks:
            print(f"  {b['ProductID']:>6}  {b.get('Name')}  [audiobook]")
        for pid, nm, why in skipped:
            print(f"  {pid:>6}  {nm}   [skip: {why}]")
        return

    roseta = get_roseta()
    print(f"roseta key: fetched ({len(roseta)} chars)\n")
    manifest = []
    for i, b in enumerate(ebooks, 1):
        pid, name = b["ProductID"], b.get("Name") or str(b["ProductID"])
        clean, stats = download_book(pid, name, token, device, roseta, fix_rtl=args.fix_rtl)
        if clean is None:
            print(f"[{i}/{len(ebooks)}] {pid} {name}  FAILED: {stats}")
            manifest.append({"pid": pid, "name": name, "status": "fail", "error": stats}); continue
        path = os.path.join(args.out, f"{pid} - {_sanitize(name)}.epub")
        with open(path, "wb") as f:
            f.write(clean)
        line = f"[{i}/{len(ebooks)}] {pid} {name}  ok ({stats['chapters']} ch, {stats['fonts']} fonts)"
        if stats["kept"]:
            line += f", {stats['kept']} chapter(s) left encrypted"
        rec = {"pid": pid, "name": name, "status": "ok", "epub": os.path.basename(path), **stats}
        if args.azw3:
            az = to_azw3(path)
            if az:
                rec["azw3"] = os.path.basename(az); line += " +azw3"
        print(line)
        manifest.append(rec)

    if args.audio and audiobooks:
        adir = os.path.join(args.out, "audiobooks")
        os.makedirs(adir, exist_ok=True)
        print(f"\naudiobooks -> {adir}/")
        for i, b in enumerate(audiobooks, 1):
            pid, name = b["ProductID"], b.get("Name") or str(b["ProductID"])
            folder, stats = download_audiobook(pid, name, token, device, roseta, adir)
            if folder is None:
                print(f"[{i}/{len(audiobooks)}] {pid} {name}  FAILED: {stats}")
                manifest.append({"pid": pid, "name": name, "status": "fail", "kind": "audio", "error": stats}); continue
            print(f"[{i}/{len(audiobooks)}] {pid} {name}  ok ({stats['chapters']} chapters)")
            manifest.append({"pid": pid, "name": name, "status": "ok", "kind": "audio",
                             "folder": os.path.basename(folder), **stats})

    with open(os.path.join(args.out, "manifest.json"), "w", encoding="utf-8") as f:
        json.dump(manifest, f, ensure_ascii=False, indent=1)
    ok = sum(1 for m in manifest if m["status"] == "ok" and m.get("kind") != "audio")
    print(f"\nDone: {ok}/{len(ebooks)} ebooks -> {args.out}/")
    if skipped:
        print("Skipped:", ", ".join(f"{p} ({w})" for p, _, w in skipped))


if __name__ == "__main__":
    main()
