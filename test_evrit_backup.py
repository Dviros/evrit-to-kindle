"""Offline checks for decryption and token handling. No network, no account."""
import base64
import hashlib
import io
import json
import os
import tempfile
import zipfile

from Crypto.Cipher import AES
from Crypto.Util.Padding import pad

import evrit_backup as ev


def _key(token, device, roseta):
    return hashlib.sha256((token + device + roseta).encode()).hexdigest()[:32].encode("ascii")


def _epub(parts):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        for name, data in parts:
            z.writestr(name, data, zipfile.ZIP_STORED if name == "mimetype" else zipfile.ZIP_DEFLATED)
    return buf.getvalue()


def check_decrypt():
    token, device, roseta = "book-token", "DEVICE-1", "roseta-key"
    uid = "urn:uuid:test-book"
    opf = (
        '<?xml version="1.0"?>'
        '<package unique-identifier="pub-id">'
        f'<dc:identifier id="pub-id">{uid}</dc:identifier>'
        "</package>"
    ).encode()
    chapter = (
        '<?xml version="1.0"?>'
        '<html xmlns="http://www.w3.org/1999/xhtml"><body>\u05e9\u05dc\u05d5\u05dd</body></html>'
    ).encode()
    ct = AES.new(_key(token, device, roseta), AES.MODE_CBC, ev.IV).encrypt(pad(chapter, 16))
    font = b"FONTDATA" + bytes(range(64))
    enc_xml = (
        '<encryption><EncryptedData>'
        '<CipherReference URI="OEBPS/fonts/book.ttf"/>'
        "</EncryptedData></encryption>"
    ).encode()
    plain = b"<html><body>already plain</body></html>"
    raw = _epub([
        ("mimetype", b"application/epub+zip"),
        ("META-INF/encryption.xml", enc_xml),
        ("OEBPS/content.opf", opf),
        ("OEBPS/chap1.xhtml", ct),
        ("OEBPS/plain.xhtml", plain),
        ("OEBPS/fonts/book.ttf", ev._idpf_deobfuscate(font, uid)),
    ])

    clean, stats = ev.decrypt_epub(raw, token, device, roseta, fix_rtl=True)
    assert stats == {"chapters": 1, "fonts": 1, "kept": 0}, stats
    with zipfile.ZipFile(io.BytesIO(clean)) as z:
        names = z.namelist()
        assert names[0] == "mimetype"
        assert "META-INF/encryption.xml" not in names
        assert z.getinfo("mimetype").compress_type == zipfile.ZIP_STORED
        body = z.read("OEBPS/chap1.xhtml")
        assert "\u05e9\u05dc\u05d5\u05dd".encode() in body
        assert body.count(b'dir="rtl"') == 1
        assert z.read("OEBPS/fonts/book.ttf") == font
        assert b'dir="rtl"' in z.read("OEBPS/plain.xhtml")

    _, bad = ev.decrypt_epub(raw, "wrong-token", device, roseta)
    assert bad["chapters"] == 0 and bad["kept"] == 1 and bad["fonts"] == 1, bad


def check_tokens():
    assert ev._bearer("abc") == "Bearer abc"
    assert ev._bearer("Bearer abc") == "Bearer abc"
    assert ev._bearer(None) is None
    access, refresh = ev._tokens_from({"Tokens": {"AccessToken": "Bearer a", "RefreshToken": "Bearer r"}})
    assert (access, refresh) == ("a", "r")
    access, refresh = ev._tokens_from({"ResponseData": {"AccessToken": "a", "RefreshToken": "r"}})
    assert (access, refresh) == ("a", "r")
    assert ev._tokens_from({}) == (None, None)

    payload = base64.urlsafe_b64encode(json.dumps({"DeviceSerialNum": "SER-1"}).encode()).decode().rstrip("=")
    assert ev.jwt_claims(f"Bearer x.{payload}.y")["DeviceSerialNum"] == "SER-1"
    assert ev._sanitize("a/b:c") == "a_b_c"
    assert ev.to_azw3(os.path.join(tempfile.gettempdir(), "no-such-book.epub")) is None


def check_cache():
    with tempfile.TemporaryDirectory() as d:
        path = os.path.join(d, "auth.json")
        with open(path, "w", encoding="utf-8") as f:
            f.write('{"old": true}')
        os.chmod(path, 0o644)
        ev._save_cache(path, {"refresh": "secret", "device": "D"})
        assert not os.path.exists(path + ".tmp")
        assert os.stat(path).st_mode & 0o777 == 0o600, oct(os.stat(path).st_mode)
        assert ev._load_cache(path) == {"refresh": "secret", "device": "D"}
        assert ev._load_cache(os.path.join(d, "missing")) == {}
        with open(path, "w", encoding="utf-8") as f:
            f.write("{")
        assert ev._load_cache(path) == {}


if __name__ == "__main__":
    check_decrypt()
    check_tokens()
    check_cache()
    print("ok")
