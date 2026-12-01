"""
VirusTotal URL reputation lookup.

Design rule for this module: it never raises. The URL scan is a supplementary
signal layered on top of the classifier - if VirusTotal is unreachable, rate
limited, or returns something unparseable, the email classification is still
perfectly valid and must still reach the user. Previously any network error
propagated out of scan_urls, through /api/analyze, and surfaced in Laravel as
"Analysis service returned an error", losing a result that had already been
computed. Being offline should cost you the link check, not the whole verdict.
"""

import os
import re
import base64
import time
import logging
from urllib.parse import urlsplit, urlunsplit

import requests
from dotenv import load_dotenv

load_dotenv()

API_KEY = os.environ.get("VIRUSTOTAL_API_KEY", "")
BASE = "https://www.virustotal.com/api/v3"
HEADERS = {"x-apikey": API_KEY}

MAX_URLS = 2
TIMEOUT = 8           # seconds per HTTP call
ANALYSIS_WAIT = 4     # seconds to let a fresh submission finish scanning

# Hard ceiling on everything scan_urls does, in seconds.
#
# Per-call timeouts alone are not enough. Two URLs can cost six HTTP calls plus
# two waits, so at 8s each a stalled VirusTotal would burn roughly a minute -
# past Laravel's own Http::timeout(30), which aborts the request and discards a
# classification that had already been computed. That is the same failure this
# module exists to prevent, so the whole scan is bounded and any URL that does
# not fit in the remaining budget is simply reported as unscanned.
TOTAL_BUDGET = 20

_log = logging.getLogger("phishing_detector")

_URL_RE = re.compile(r'https?://[^\s\'"<>()\[\]\\]+')


def is_configured() -> bool:
    """Whether an API key is set. Reported by /api/health; the key never is."""
    return bool(API_KEY)


def extract_urls(text: str) -> list[str]:
    seen = dict.fromkeys(_URL_RE.findall(text))
    return list(seen)[:MAX_URLS]


def _shareable(url: str) -> tuple[str, str | None]:
    """
    The link minus its query string and fragment, and its bare origin.

    Those are the only forms of a link that leave this service. The full link
    can carry a one-time secret - a password-reset or magic-login token - and a
    fresh VirusTotal submission has scanning engines fetch it (which can use the
    token up) and makes it visible to VirusTotal's other users. So existing
    reports are looked up without the query, and an unseen link is submitted as
    its origin only, which identifies the site without identifying the user.
    """
    try:
        parts = urlsplit(url)
    except ValueError:
        # Malformed (an unbalanced "[" in the host, say): still drop the query
        # by hand, but there is no origin worth submitting.
        return re.split(r"[?#]", url, maxsplit=1)[0], None

    host = parts.netloc.rsplit("@", 1)[-1]      # drop any user:pass@ prefix
    link = urlunsplit((parts.scheme, host, parts.path, "", ""))
    origin = urlunsplit((parts.scheme, host, "/", "", "")) if host else None
    return link, origin


def _url_id(url: str) -> str:
    return base64.urlsafe_b64encode(url.encode()).decode().rstrip("=")


def _unscanned(url: str) -> dict:
    """The shape the API returns when a link could not be checked."""
    return {"url": url, "status": "error", "malicious": 0, "suspicious": 0, "total": 0}


def _request_json(method: str, path: str, timeout: float, **kwargs) -> dict | None:
    """
    Make one call to VirusTotal and return parsed JSON, or None on any failure.

    Catches RequestException (covers timeouts, DNS failure, connection refused,
    TLS errors) and a non-200 status, and treats a body that is not valid JSON
    the same way. Nothing escapes.
    """
    if timeout <= 0:
        return None

    try:
        response = requests.request(
            method, f"{BASE}{path}", headers=HEADERS, timeout=timeout, **kwargs
        )
    except requests.RequestException as exc:
        _log.warning("virustotal_unreachable | %s %s | %s", method, path, exc)
        return None

    if response.status_code != 200:
        # 401 = bad key, 429 = quota exhausted (the free tier allows 4/min),
        # 404 = URL not in the database yet, which is normal and handled by
        # the caller falling through to _submit.
        _log.info("virustotal_http | %s %s | status=%d", method, path, response.status_code)
        return None

    try:
        return response.json()
    except ValueError:
        _log.warning("virustotal_bad_json | %s %s", method, path)
        return None


def _lookup(url: str, budget: float = TIMEOUT) -> dict | None:
    """Ask for an existing report. Returns None if VirusTotal has not seen it."""
    return _request_json("GET", f"/urls/{_url_id(url)}", timeout=min(TIMEOUT, budget))


def _submit(url: str, budget: float = TIMEOUT * 2 + ANALYSIS_WAIT) -> dict | None:
    """
    Submit an unseen URL for scanning, wait briefly, then read the analysis.

    Only ever called with a link's origin - see _shareable. Needs two calls plus a wait, so it is skipped entirely when the remaining
    budget cannot cover them - a half-finished submission tells us nothing.
    """
    if budget < ANALYSIS_WAIT + 2:
        return None

    submission = _request_json("POST", "/urls", timeout=min(TIMEOUT, budget), data={"url": url})
    if not submission:
        return None

    payload = submission.get("data")
    analysis_id = payload.get("id") if isinstance(payload, dict) else None
    if not analysis_id:
        _log.warning("virustotal_no_analysis_id | url=%s", url)
        return None

    time.sleep(ANALYSIS_WAIT)
    return _request_json("GET", f"/analyses/{analysis_id}", timeout=TIMEOUT)


def scan_urls(urls: list[str]) -> list[dict]:
    if not urls:
        return []

    # Results carry the stripped link too, so a token does not reach the
    # database or audit.log by way of the scan results either.
    links = list(dict.fromkeys(_shareable(url) for url in urls))

    # Fail loudly in the log but quietly in the response. Without this the
    # missing key showed up only as every link mysteriously erroring.
    if not API_KEY:
        _log.warning(
            "virustotal_no_api_key | set VIRUSTOTAL_API_KEY in .env | skipping %d url(s)",
            len(links),
        )
        return [_unscanned(url) for url, _origin in links]

    results = []
    deadline = time.monotonic() + TOTAL_BUDGET

    for url, origin in links:
        remaining = deadline - time.monotonic()
        if remaining <= 1:
            _log.info("virustotal_budget_spent | skipping %s", url)
            results.append(_unscanned(url))
            continue

        data = _lookup(url, remaining)
        if data is None and origin:
            data = _submit(origin, deadline - time.monotonic())

        if data is None:
            results.append(_unscanned(url))
            continue

        payload = data.get("data")
        attrs = payload.get("attributes", {}) if isinstance(payload, dict) else {}
        stats = attrs.get("last_analysis_stats") or attrs.get("stats") or {}

        # Keep only real integers - a malformed body must not make sum() raise,
        # and bool is a subclass of int so it has to be excluded explicitly.
        counts = {
            k: v for k, v in stats.items()
            if isinstance(v, int) and not isinstance(v, bool)
        }

        # No engine results at all is not a clean bill of health. Reporting it
        # as "0/0 engines flagged this link" would read as reassurance we have
        # not actually earned.
        if not counts:
            results.append(_unscanned(url))
            continue

        malicious = counts.get("malicious", 0)
        suspicious = counts.get("suspicious", 0)

        results.append({
            "url": url,
            "status": "malicious" if malicious > 0 else "suspicious" if suspicious > 0 else "clean",
            "malicious": malicious,
            "suspicious": suspicious,
            "total": sum(counts.values()),
        })

        time.sleep(0.5)

    return results


MAX_FILES = 3
FILE_BUDGET = 12   # seconds for all file lookups together


def lookup_files(hashes: list[str]) -> dict[str, dict]:
    """
    What VirusTotal already knows about attachments, by SHA-256.

    Only the hash is sent: the file itself is never uploaded, because an
    upload makes it available to VirusTotal's other users and an attachment
    can hold personal documents. A file VirusTotal has never seen is
    reported as "unknown", which is not a clean bill of health.

    Like scan_urls this never raises; anything that goes wrong is "error".
    """
    results: dict[str, dict] = {}
    hashes = [h for h in dict.fromkeys(hashes) if re.fullmatch(r"[0-9a-f]{64}", h or "")][:MAX_FILES]
    if not hashes:
        return results

    if not API_KEY:
        _log.warning("virustotal_no_api_key | skipping %d file(s)", len(hashes))
        return {h: {"status": "error", "malicious": 0, "suspicious": 0, "total": 0} for h in hashes}

    deadline = time.monotonic() + FILE_BUDGET
    for sha256 in hashes:
        remaining = deadline - time.monotonic()
        if remaining <= 1:
            results[sha256] = {"status": "error", "malicious": 0, "suspicious": 0, "total": 0}
            continue

        try:
            response = requests.get(f"{BASE}/files/{sha256}", headers=HEADERS, timeout=min(TIMEOUT, remaining))
        except requests.RequestException as exc:
            _log.warning("virustotal_unreachable | GET /files | %s", exc)
            results[sha256] = {"status": "error", "malicious": 0, "suspicious": 0, "total": 0}
            continue

        if response.status_code == 404:
            results[sha256] = {"status": "unknown", "malicious": 0, "suspicious": 0, "total": 0}
            continue
        if response.status_code != 200:
            _log.info("virustotal_http | GET /files | status=%d", response.status_code)
            results[sha256] = {"status": "error", "malicious": 0, "suspicious": 0, "total": 0}
            continue

        try:
            payload = response.json().get("data") or {}
            stats = (payload.get("attributes") or {}).get("last_analysis_stats") or {}
        except (ValueError, AttributeError):
            stats = {}
        counts = {k: v for k, v in stats.items() if isinstance(v, int) and not isinstance(v, bool)}
        malicious = counts.get("malicious", 0)
        suspicious = counts.get("suspicious", 0)
        results[sha256] = {
            "status": ("malicious" if malicious > 0 else "suspicious" if suspicious > 0 else "clean") if counts else "unknown",
            "malicious": malicious,
            "suspicious": suspicious,
            "total": sum(counts.values()),
        }

    return results
