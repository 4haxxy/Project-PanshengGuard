"""
Reading a whole email file (.eml).

Pasted text only carries what the reader could see. The original file also
carries what the text model cannot judge:

  - who really sent it: the receiving server's SPF, DKIM and DMARC results,
    and addresses that do not agree with each other;
  - what is attached: names, types, sizes and SHA-256 fingerprints, and
    inside PDF attachments, their links and any JavaScript, launch actions
    or hidden files;
  - what its pictures say: QR codes, and emails that are mostly pictures so
    that text filters have nothing to read.

Nothing here opens, runs or renders an attachment. Files are hashed and their
names and first bytes inspected; PDFs are parsed for their structure, never
displayed; pictures are decoded to pixels only to look for QR codes. Remote
images are counted, never fetched.
"""

from __future__ import annotations

import hashlib
import html as html_lib
import io
import re
import time
import zipfile
from email import policy
from email.message import EmailMessage
from email.parser import BytesParser
from email.utils import getaddresses, parseaddr

import numpy as np

try:  # QR decoding is optional: without OpenCV the rest still works.
    import cv2
except ImportError:  # pragma: no cover
    cv2 = None

try:  # So is reading inside PDF attachments.
    from pypdf import PdfReader
except ImportError:  # pragma: no cover
    PdfReader = None


MAX_EML_BYTES = 10 * 1024 * 1024
MAX_ATTACHMENTS = 25
MAX_IMAGES_DECODED = 15
MAX_IMAGE_BYTES = 8 * 1024 * 1024
MAX_TEXT_CHARS = 45_000          # stays under the API's 50,000-character limit
IMAGE_HEAVY_WORDS = 15           # fewer readable words than this, plus pictures
PDF_MAX_PAGES = 30               # pages whose link annotations are read
PDF_TEXT_PAGES = 10              # pages whose text is searched for written-out links
PDF_BUDGET = 4.0                 # seconds for one PDF, however it is built
PDF_MAX_LINKS = 15

DANGEROUS = {
    "exe", "scr", "com", "pif", "bat", "cmd", "msi", "msp", "js", "jse", "vbs", "vbe",
    "wsf", "wsh", "hta", "ps1", "psm1", "jar", "lnk", "reg", "cpl", "dll", "iso", "img",
    "vhd", "vhdx", "one", "chm", "scf", "url", "appx", "msix", "apk", "application",
}
MACRO = {"docm", "dotm", "xlsm", "xltm", "xlsb", "xlam", "pptm", "potm", "ppsm", "sldm"}
WEBPAGE = {"html", "htm", "shtml", "xhtml", "svg", "mht", "mhtml", "shtm"}
ARCHIVE = {"zip", "rar", "7z", "gz", "tgz", "tar", "cab", "ace", "arj", "xz", "bz2", "z"}
DOCUMENT = {"pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "rtf", "odt", "ods", "txt",
            "csv", "jpg", "jpeg", "png", "gif", "bmp", "tif", "tiff", "heic", "webp"}

# First bytes of common file types, to catch a file named for one type that is another.
MAGIC = [
    (b"MZ", "a Windows program"),
    (b"\x7fELF", "a Linux program"),
    (b"%PDF", "a PDF"),
    (b"PK\x03\x04", "a zip archive"),
    (b"Rar!", "a RAR archive"),
    (b"7z\xbc\xaf\x27\x1c", "a 7-Zip archive"),
    (b"\x89PNG", "a PNG image"),
    (b"\xff\xd8\xff", "a JPEG image"),
    (b"GIF8", "a GIF image"),
]
EXPECTED_MAGIC = {
    "pdf": "a PDF", "png": "a PNG image", "jpg": "a JPEG image", "jpeg": "a JPEG image",
    "gif": "a GIF image", "zip": "a zip archive", "docx": "a zip archive",
    "xlsx": "a zip archive", "pptx": "a zip archive", "rar": "a RAR archive", "7z": "a 7-Zip archive",
}

_URL_RE = re.compile(r"https?://[^\s<>\"')\]]+", re.IGNORECASE)
_HREF_RE = re.compile(r"""href\s*=\s*["']?\s*(https?://[^"'\s>]+)""", re.IGNORECASE)
_IMG_REMOTE_RE = re.compile(r"""<img\b[^>]*\bsrc\s*=\s*["']?\s*https?://""", re.IGNORECASE)
_IPV4_RE = re.compile(r"\[?(\d{1,3}(?:\.\d{1,3}){3})\]?")


def _finding(code: str, text: str, severity: str) -> dict:
    return {"code": code, "text": text, "severity": severity}


def _domain(address: str) -> str | None:
    address = (address or "").strip().strip("<>").lower()
    return address.rsplit("@", 1)[1].strip(".") if "@" in address else None


def _ext(name: str) -> str:
    return name.rsplit(".", 1)[1].lower().strip() if "." in name else ""


# ----------------------------------------------------------------------
# Headers
# ----------------------------------------------------------------------

def _auth_results(msg: EmailMessage) -> dict:
    """
    SPF, DKIM and DMARC as the receiving server recorded them.

    The topmost Authentication-Results header is the one added by the
    mailbox provider (Gmail, Outlook) that delivered the message; anything
    below it could have been written by the sender.
    """
    result = {"spf": None, "dkim": None, "dmarc": None, "source": None}

    for name in ("Authentication-Results", "ARC-Authentication-Results"):
        header = msg.get(name)
        if header:
            text = str(header).lower()
            for key in ("spf", "dkim", "dmarc"):
                m = re.search(rf"\b{key}\s*=\s*([a-z]+)", text)
                if m:
                    result[key] = m.group(1)
            result["source"] = name
            break

    if result["spf"] is None and msg.get("Received-SPF"):
        m = re.match(r"\s*([a-z]+)", str(msg.get("Received-SPF")).lower())
        if m:
            result["spf"] = m.group(1)
            result["source"] = result["source"] or "Received-SPF"

    return result


def _origin_ip(msg: EmailMessage) -> str | None:
    """The first public IP address in the oldest Received header."""
    for header in reversed(msg.get_all("Received") or []):
        for ip in _IPV4_RE.findall(str(header)):
            parts = [int(p) for p in ip.split(".")]
            if any(p > 255 for p in parts):
                continue
            private = (parts[0] in (10, 127, 0) or (parts[0] == 172 and 16 <= parts[1] <= 31)
                       or (parts[0] == 192 and parts[1] == 168) or (parts[0] == 169 and parts[1] == 254))
            if not private:
                return ip
    return None


def _headers(msg: EmailMessage) -> tuple[dict, list[dict]]:
    name, address = parseaddr(str(msg.get("From", "")))
    reply_to = [a for _, a in getaddresses([str(h) for h in (msg.get_all("Reply-To") or [])]) if a]
    return_path = parseaddr(str(msg.get("Return-Path", "")))[1]

    from_domain = _domain(address)
    reply_domain = _domain(reply_to[0]) if reply_to else None
    return_domain = _domain(return_path)
    auth = _auth_results(msg)

    findings = []
    meaning = {
        "spf": "the server that sent it is not allowed to send email for this domain.",
        "dkim": "the email's signature does not match, so it was changed on the way or not signed by this domain.",
        "dmarc": "the email does not pass the rules the domain's owner set for its email.",
    }
    for key, label in (("spf", "SPF"), ("dkim", "DKIM"), ("dmarc", "DMARC")):
        value = auth[key]
        if value in ("fail", "softfail", "permerror"):
            findings.append(_finding(f"{key}_fail", f"{label} check failed ({value}): {meaning[key]}", "high" if key != "spf" or value == "fail" else "medium"))
    if auth["source"] is None:
        findings.append(_finding("no_auth_results", "The file has no SPF, DKIM or DMARC results, so the sender cannot be confirmed. Download the email from your mailbox (Show original) to include them.", "info"))
    if from_domain and reply_domain and reply_domain != from_domain and not reply_domain.endswith("." + from_domain) and not from_domain.endswith("." + reply_domain):
        findings.append(_finding("reply_to_mismatch", f"Replies go to {reply_domain}, not to the sender's domain {from_domain}.", "medium"))
    if from_domain and return_domain and return_domain != from_domain and not return_domain.endswith("." + from_domain) and not from_domain.endswith("." + return_domain):
        findings.append(_finding("return_path_mismatch", f"The message was sent from {return_domain} on behalf of {from_domain}. Mailing services do this legitimately, but it also hides who really sent it.", "info"))

    return {
        "subject": str(msg.get("Subject", "") or "").strip(),
        "from_name": (name or "").strip(),
        "from_address": address.lower() or None,
        "from_domain": from_domain,
        "reply_to_domain": reply_domain,
        "return_path_domain": return_domain,
        "date": str(msg.get("Date", "") or "").strip() or None,
        "auth": auth,
        "received_hops": len(msg.get_all("Received") or []),
        "origin_ip": _origin_ip(msg),
    }, findings


# ----------------------------------------------------------------------
# Attachments
# ----------------------------------------------------------------------

def _attachment_flags(name: str, data: bytes) -> list[dict]:
    flags = []
    lowered = name.lower()
    ext = _ext(lowered)
    parts = [p for p in lowered.split(".")[1:] if p]

    if "‮" in name:
        flags.append(_finding("rtl_override", "The file name hides a right-to-left character that disguises its real extension.", "high"))
    if len(parts) >= 2 and parts[-2] in DOCUMENT and (ext in DANGEROUS or ext in WEBPAGE):
        flags.append(_finding("double_extension", f"Double extension: it looks like a .{parts[-2]} file but is really .{ext}.", "high"))
    elif ext in DANGEROUS:
        flags.append(_finding("dangerous_type", f"Program or script file (.{ext}). Never open it.", "high"))
    if ext in MACRO:
        flags.append(_finding("macro", "Office file with macros, which can run code when opened.", "high"))
    if ext in WEBPAGE:
        flags.append(_finding("webpage", "Web page attachment. Fake sign-in pages are often sent this way.", "high"))

    actual = next((label for magic, label in MAGIC if data.startswith(magic)), None)
    expected = EXPECTED_MAGIC.get(ext)
    if actual and expected and actual != expected:
        flags.append(_finding("disguised", f"Named .{ext} but the file is actually {actual}.", "high"))
    elif actual in ("a Windows program", "a Linux program") and ext not in DANGEROUS:
        flags.append(_finding("disguised", f"The file is actually {actual}, whatever its name says.", "high"))

    if ext in ARCHIVE:
        severity = "medium"
        text = "Archive file: it can hide other files from a quick look."
        if ext == "zip" or data.startswith(b"PK\x03\x04"):
            try:
                with zipfile.ZipFile(io.BytesIO(data)) as zf:
                    infos = zf.infolist()[:200]
                    if any(i.flag_bits & 0x1 for i in infos):
                        severity = "high"
                        text = "Password-protected archive: antivirus cannot look inside it."
                    inner = [i.filename for i in infos if _ext(i.filename.lower()) in DANGEROUS | MACRO | WEBPAGE]
                    if inner:
                        severity = "high"
                        text += f" It contains {inner[0]}{' and more' if len(inner) > 1 else ''}."
            except (zipfile.BadZipFile, ValueError, OSError):
                pass
        flags.append(_finding("archive", text, severity))

    return flags


# ----------------------------------------------------------------------
# PDF attachments
# ----------------------------------------------------------------------

# Names that make a PDF do something when it is opened, as malware analysts'
# pdfid tool counts them. Searched in the raw bytes, so they are found even
# where pypdf cannot parse the file.
_PDF_ACTIVE = [
    (re.compile(rb"/JavaScript(?![A-Za-z])|/JS(?![A-Za-z])"), "pdf_javascript",
     "The PDF contains JavaScript, which can run as soon as it is opened.", "high"),
    (re.compile(rb"/Launch(?![A-Za-z])"), "pdf_launch",
     "The PDF can start other programs when it is opened (a Launch action).", "high"),
    (re.compile(rb"/EmbeddedFiles?(?![A-Za-z])"), "pdf_embedded",
     "The PDF carries other files hidden inside it.", "medium"),
]


def _inspect_pdf(data: bytes) -> tuple[list[dict], list[str]]:
    """
    Warning signs and links inside a PDF attachment, without opening it.

    The PDF is parsed, never rendered or run: pypdf reads its structure, the
    link annotations a reader would make clickable, and the text of the first
    pages for links written out in full. Work stops after PDF_BUDGET seconds,
    so a PDF built to be slow to parse cannot hold up the analysis.
    """
    flags: list[dict] = []
    seen_codes: set[str] = set()

    def flag(code: str) -> None:
        if code not in seen_codes:
            _, _, text, severity = next(p for p in _PDF_ACTIVE if p[1] == code)
            flags.append(_finding(code, text, severity))
            seen_codes.add(code)

    # Stream contents are left out of the raw search: compressed bytes contain
    # "/JS" by chance often enough to raise false alarms.
    outside_streams = re.sub(rb"stream\r?\n.*?endstream", b"", data, flags=re.S)
    for pattern, code, _text, _severity in _PDF_ACTIVE:
        if pattern.search(outside_streams):
            flag(code)

    urls: list[str] = []
    if PdfReader is None:
        return flags, urls

    started = time.monotonic()
    try:
        reader = PdfReader(io.BytesIO(data), strict=False)
        if reader.is_encrypted:
            try:
                opened = reader.decrypt("")
            except Exception:
                opened = 0
            if not opened:
                flags.append(_finding("pdf_encrypted", "Password-protected PDF: what is inside cannot be checked.", "medium"))
                return flags, urls

        # The same signs found through the structure, which also covers
        # objects stored compressed where the raw search cannot see them.
        root = reader.trailer.get("/Root")
        root = root.get_object() if root is not None else {}
        names = root.get("/Names")
        names = names.get_object() if names is not None else {}
        if "/JavaScript" in names:
            flag("pdf_javascript")
        if "/EmbeddedFiles" in names:
            flag("pdf_embedded")
        opening = root.get("/OpenAction")
        opening = opening.get_object() if opening is not None else None
        if hasattr(opening, "get"):
            if str(opening.get("/S", "")) == "/JavaScript":
                flag("pdf_javascript")
            elif str(opening.get("/S", "")) == "/Launch":
                flag("pdf_launch")

        for number, page in enumerate(reader.pages):
            if number >= PDF_MAX_PAGES or time.monotonic() - started > PDF_BUDGET:
                break

            annotations = page.get("/Annots")
            annotations = annotations.get_object() if annotations is not None else []
            for annotation in annotations or []:
                annotation = annotation.get_object()
                action = annotation.get("/A")
                action = action.get_object() if action is not None else None
                if not action:
                    continue
                kind = str(action.get("/S", ""))
                if kind == "/URI" and action.get("/URI"):
                    urls.append(str(action.get("/URI")).strip())
                elif kind == "/Launch":
                    flag("pdf_launch")
                elif kind == "/JavaScript":
                    flag("pdf_javascript")

            if number < PDF_TEXT_PAGES:
                try:
                    text = page.extract_text() or ""
                except Exception:
                    text = ""
                urls.extend(_URL_RE.findall(text))
    except Exception:
        # A PDF pypdf cannot read is reported by what the raw bytes showed.
        pass

    urls = [u for u in dict.fromkeys(u.rstrip(".,;)") for u in urls) if u.lower().startswith(("http://", "https://"))]
    return flags, urls[:PDF_MAX_LINKS]


def _host(url: str) -> str | None:
    host = re.sub(r"^https?://", "", url, flags=re.I).split("/")[0].split("?")[0].split("#")[0].split("@")[-1].split(":")[0].lower()
    return host.removeprefix("www.") or None


# ----------------------------------------------------------------------
# Body and pictures
# ----------------------------------------------------------------------

def _html_to_text(markup: str) -> str:
    markup = re.sub(r"(?is)<(script|style|head)\b.*?</\1>", " ", markup)
    markup = re.sub(r"(?i)<br\s*/?>|</p>|</div>|</tr>|</h[1-6]>|</li>", "\n", markup)
    markup = re.sub(r"<[^>]+>", " ", markup)
    text = html_lib.unescape(markup)
    text = re.sub(r"[ \t\r\f\v]+", " ", text)
    return re.sub(r"\n\s*\n+", "\n\n", text).strip()


def _decode_qr(data: bytes) -> list[str]:
    if cv2 is None or len(data) > MAX_IMAGE_BYTES:
        return []
    image = cv2.imdecode(np.frombuffer(data, np.uint8), cv2.IMREAD_GRAYSCALE)
    if image is None or image.size == 0:
        return []
    detector = cv2.QRCodeDetector()
    found: list[str] = []
    # Small images decode better a little larger; very large ones smaller.
    for scale in (1.0, 2.0, 0.5):
        if scale != 1.0:
            h, w = image.shape[:2]
            if min(h, w) * scale < 40 or max(h, w) * scale > 4000:
                continue
            candidate = cv2.resize(image, None, fx=scale, fy=scale, interpolation=cv2.INTER_NEAREST if scale > 1 else cv2.INTER_AREA)
        else:
            candidate = image
        try:
            ok, values, _points, _ = detector.detectAndDecodeMulti(candidate)
        except cv2.error:
            ok, values = False, ()
        found = [v for v in (values or ()) if v]
        if ok and found:
            break
    return list(dict.fromkeys(found))


def _describe_qr(value: str, source: str) -> dict:
    text = value.strip()
    if re.match(r"(?i)^(https?://|www\.)", text):
        url = text if text.lower().startswith("http") else "http://" + text
        return {"source": source, "kind": "link", "url": url}
    if text.startswith("000201"):
        # EMVCo merchant QR: DuitNow and other payment QR codes.
        return {"source": source, "kind": "payment", "url": None}
    return {"source": source, "kind": "text", "url": None}


# ----------------------------------------------------------------------
# Entry point
# ----------------------------------------------------------------------

def parse(raw: bytes) -> dict:
    """
    Read an .eml file. Raises ValueError when the bytes are not an email.

    Returns:
      text        subject and readable body, for the text model
      sender      the From address, for the sender/link checks
      extra_urls  links the readable text does not show: HTML hrefs and
                  links decoded from QR codes
      report      everything else, safe to store: no attachment contents,
                  and links from QR codes reduced to their host
    """
    if len(raw) > MAX_EML_BYTES:
        raise ValueError("The file is larger than 10 MB.")

    msg = BytesParser(policy=policy.default).parsebytes(raw)
    if not any(msg.get(h) for h in ("From", "Subject", "Date", "Message-ID", "To", "Received")):
        raise ValueError("This file does not look like an email (.eml). Download it from your mailbox with \"Download message\" or \"Show original\".")

    header, findings = _headers(msg)

    plain, markup = [], []
    attachments: list[dict] = []
    qr_codes: list[dict] = []
    pdf_urls: list[str] = []
    images = decoded = 0

    for part in msg.walk():
        if part.is_multipart():
            continue
        content_type = part.get_content_type()
        disposition = part.get_content_disposition()
        filename = part.get_filename()

        if disposition != "attachment" and not filename and content_type in ("text/plain", "text/html"):
            try:
                body = part.get_content()
            except (LookupError, ValueError, AssertionError):
                body = (part.get_payload(decode=True) or b"").decode("utf-8", "replace")
            (plain if content_type == "text/plain" else markup).append(str(body))
            continue

        data = part.get_payload(decode=True) or b""
        if not data and not filename:
            continue
        if len(attachments) >= MAX_ATTACHMENTS:
            continue

        is_image = content_type.startswith("image/")
        name = (filename or f"unnamed.{content_type.split('/')[-1]}").strip()
        entry = {
            "filename": name[:200],
            "content_type": content_type,
            "size": len(data),
            "sha256": hashlib.sha256(data).hexdigest(),
            "inline": disposition == "inline" or bool(part.get("Content-ID")),
            "is_image": is_image,
            "flags": _attachment_flags(name, data),
            "virustotal": None,
        }
        attachments.append(entry)

        if b"%PDF" in data[:1024]:
            pdf_flags, links = _inspect_pdf(data)
            entry["flags"].extend(pdf_flags)
            # Stored as hosts only; the full links go to the checks below.
            entry["pdf_links"] = list(dict.fromkeys(filter(None, (_host(u) for u in links))))
            pdf_urls.extend(links)

        if is_image:
            images += 1
            if decoded < MAX_IMAGES_DECODED:
                decoded += 1
                for value in _decode_qr(data):
                    qr_codes.append(_describe_qr(value, name[:200]))

    html_body = "\n".join(markup)
    body = "\n".join(plain).strip() or _html_to_text(html_body)
    remote_images = len(_IMG_REMOTE_RE.findall(html_body))

    text = (header["subject"] + "\n\n" + body).strip()[:MAX_TEXT_CHARS]
    words = len(re.findall(r"[^\W\d_]{2,}", body))

    if words < IMAGE_HEAVY_WORDS and (images or remote_images):
        findings.append(_finding("image_heavy", "Most of this email is pictures, with almost no text. Scammers do this so text filters have nothing to read.", "high"))

    for qr in qr_codes:
        if qr["kind"] == "link":
            findings.append(_finding("qr_link", "A QR code in a picture leads to a website. Links hidden in QR codes avoid link scanners; check the address before scanning it with your phone.", "medium"))
            break
    if any(q["kind"] == "payment" for q in qr_codes):
        findings.append(_finding("qr_payment", "A payment QR code (such as DuitNow) is in a picture. Pay only through your bank's app, never a QR code sent by email.", "medium"))

    if any(a.get("pdf_links") for a in attachments):
        findings.append(_finding("pdf_links", "A PDF attachment contains links. They are checked with the email's other links under Threat intelligence.", "info"))

    seen = set(_URL_RE.findall(text))
    extra_urls = [u for u in dict.fromkeys(_HREF_RE.findall(html_body)) if u not in seen]
    extra_urls += [q["url"] for q in qr_codes if q["url"] and q["url"] not in seen]
    extra_urls += [u for u in pdf_urls if u not in seen]

    # Stored copy: QR links reduced to the host, never the full address.
    stored_qr = [{"source": q["source"], "kind": q["kind"], "host": _host(q["url"]) if q["url"] else None} for q in qr_codes]

    if not text:
        names = ", ".join(a["filename"] for a in attachments[:5])
        text = f"This email has no text, only pictures or attachments: {names}" if names else ""

    return {
        "text": text,
        "sender": header["from_address"],
        "extra_urls": list(dict.fromkeys(extra_urls))[:20],
        # Checked with VirusTotal first: the links a reader never sees as text,
        # QR codes, then links inside PDF attachments, then HTML links.
        "priority_urls": list(dict.fromkeys([q["url"] for q in qr_codes if q["url"]] + pdf_urls + extra_urls))[:20],
        "report": {
            **header,
            "attachments": attachments,
            "images": images,
            "remote_images": remote_images,
            "body_words": words,
            "qr_codes": stored_qr,
            "findings": findings,
        },
    }
