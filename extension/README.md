# PanshengGuard browser extension

Checks the email you are reading in Gmail against the PanshengGuard detector,
without copying it into the website. Scans made here are saved to your account
and appear in the same history and dashboard as scans made on the site.

People who use the public site install it from <https://pansheng.my/extension>.
That page zips this folder on every download, so the download always matches
the code here, and it walks through each step below.

## Loading it

1. Start both servers:

   ```powershell
   # Terminal 1 — detection service (from the project folder)
   cd Piton
   .\.venv\Scripts\python.exe -m uvicorn main:app --port 8000

   # Terminal 2 — web app (from the project folder)
   cd Laravel\phishing-frontend
   php artisan serve --port=8001 --no-reload
   ```

2. Open `chrome://extensions` and turn on **Developer mode** (top right).
3. Click **Load unpacked** and pick this folder (`extension` in the project folder).
4. Sign in at <http://127.0.0.1:8001>, open **Profile → Browser Extension**, and
   click **Generate token**. Copy it — it is shown once.
5. Click the extension icon, set **Server address** to `http://127.0.0.1:8001`,
   paste the token, press **Save**, then **Test connection**. It should say
   `Connected as <your name>`.

## Using it

Open a message in Gmail. A **Scan with PanshengGuard** button appears above the
message body; the verdict banner is drawn in place underneath it.

Scanning is manual, not automatic. Checking every message as it opens would send
the whole mailbox to the server and exhaust the per-user rate limit within
seconds of scrolling.

### What gets highlighted

After a scan, the phrases that produced the verdict are marked up **inside the
message**, colour-coded by manipulation technique:

| Colour | Technique |
|---|---|
| Amber | Urgency — deadlines, "act now" |
| Blue | False authority — banks, security teams, IT helpdesk |
| Red | Fear — suspension, loss of access, legal threats |
| Purple | Scarcity — final warning, one attempt, limited time |

The banner lists how many phrases were marked and which techniques appeared.

Matching follows the scoring service exactly: a keyword has to start a word but
may run on at the end. So "expire" marks the whole of "expires", while "bank" is
not matched inside "Maybank2u" and "now" is not matched inside "know".

### What the banner shows

The banner uses the same design as the PanshengGuard website:

- **Two scores out of 10**, the same CVSS-style conversion the website uses: **phishing probability** (the model's probability × 10) and **sophistication** (`sophistication_score` / 10), each on one decimal.
- **Severity bands** (CVSS v3): None 0.0, Low 0.1–3.9, Medium 4.0–6.9, High 7.0–8.9, Critical 9.0–10.0. The card follows the phishing probability, and higher bands get a stronger card. On None and Low, the reasons sit behind a summary line.
- **Detected techniques** as chips, plus the structural red flags.
- **Serious warning signs** in a red box above the scores, the same list the website report shows: a disguised attachment, a failed sender check, a picture-only email, a link that imitates a brand. When the words look harmless but one of these is found, the box says so and the card no longer folds away.
- **Email file** (full check only): SPF, DKIM and DMARC results, each attachment with its warnings, and how many pictures and QR codes were read.
- **VirusTotal**, on one line: how many links and attachments it checked and how many it flags, or that its limit of four checks a minute was reached.
- **What was checked**, on one line: the whole email, or the text only and why.
- **View full report** opens the saved report on the website. **Scan again** re-runs the scan.

While the request is running, a loading card shows the steps of the analysis. If the request fails, the card shows the error and a **Try again** button.

### Full check: the whole email, attachments included

The page Gmail shows has the words but not the attachments, the QR codes in
pictures or the sender checks in the headers. With **Full check in Gmail** on
(the default, in the popup's **Settings**), pressing the scan button:

1. asks Gmail for the original message, the same file as Gmail's
   **⋮ More → Download message**, using your signed-in Gmail session;
2. sends it to `POST /api/extension/analyze-eml`, where it is analysed exactly
   like an `.eml` file uploaded on the website: attachments, PDFs, QR codes,
   SPF/DKIM/DMARC. The file is read in memory and not kept.

Attachments are never opened or run. With **Check with VirusTotal** on (also the
default), the email's links are checked with VirusTotal and each attachment's
SHA-256 fingerprint is looked up there; the files themselves are never uploaded.
The banner says what VirusTotal checked and how many it flags, and each
attachment shows its VirusTotal result (flagged, clean, never seen).

Gmail's download address is not a public API either. The extension tries a few
known addresses and accepts the answer only if it looks like an email file. If
none works, the email is over 10 MB, or the server cannot read it, the scan falls
back to the text on the page, and the banner says **Checked the text only** with
the reason. Turn the switch off to always send the text only.

The report's evidence hash then covers the whole file, so the verification page
asks for the `.eml` file: in Gmail, **⋮ More → Download message**.

## If the in-page button does not appear

The extension reads Gmail's DOM using class names (`div.a3s` for the body,
`h2.hP` for the subject). These are not a public API and Google can change them
at any time.

The popup has a **paste box** for exactly this case. It talks to the same
endpoint and does not touch Gmail's DOM, so it keeps working whatever Google
changes. Use it if the button is missing.

## How it is wired

```
Gmail page  ──►  content.js   (reads the message, fetches the original from
                     │          mail.google.com for the full check, draws the banner)
                     │  chrome.runtime.sendMessage
                     ▼
                background.js  (holds the token, makes the request)
                     │  POST /api/extension/analyze-eml   (whole file)
                     │  POST /api/extension/analyze       (text only)
                     ▼
                  Laravel      (validates the token, saves the scan)
                     │  POST /api/analyze-eml  or  /api/analyze
                     ▼
                  FastAPI      (TF-IDF + features, email file checks, VirusTotal)
```

The request to PanshengGuard happens in the service worker rather than the
content script for two reasons: a request from inside `mail.google.com` would be
cross-origin and blocked, and the API token never has to be exposed to page
scripts. The original message is the reverse case: it lives on
`mail.google.com`, so the content script fetches it there, same-origin, and
passes it to the service worker as a `data:` URL. The service worker accepts
only `data:` URLs for this, so it never fetches an address it was handed.

## Authentication

Session cookies cannot be used — the extension calls from a `chrome-extension://`
origin and does not carry the site's cookies. Making them work cross-origin would
need `SameSite=None; Secure`, which needs HTTPS the local setup does not have.

So the extension authenticates with a bearer token. Only its SHA-256 hash is
stored in the database, which is why the plain value is shown once and cannot be
retrieved later. Generating a new token revokes the old one.

## Files

| File | Purpose |
|---|---|
| `manifest.json` | Manifest V3 declaration, permissions, content script registration |
| `background.js` | Service worker — the only place that holds the token or calls the API |
| `content.js` | Injected into Gmail; extracts the message or fetches the original, draws the banner |
| `content.css` | Banner styling, scoped under `.pg-` so it cannot inherit Gmail's CSS |
| `popup.html` / `popup.css` / `popup.js` | Paste-box scanner, result card, settings (connection, full check, VirusTotal) |
| `icons/` | Toolbar and extensions-page icons: 16/32 from the site's `public/favicon.svg`, 48/128 from `public/icons/icon-512.png` |

## Known limits

- Gmail only. Outlook and Yahoo use entirely different markup.
- VirusTotal's free tier allows four requests a minute (500 a day), shared by
  every user of the site. Each scan checks at most two links and three
  attachments. When the limit is reached, the banner says VirusTotal could not
  answer; scan again a minute later, or turn **Check with VirusTotal** off.
  Lookalike links are caught either way: that check needs no outside service.
- The full check depends on Gmail serving the original message from its own
  address. If Google changes that, the scan falls back to the text and says so.
- The server address defaults to `https://pansheng.my`, so a copy downloaded from
  the site works once a token is pasted. When you run the site locally, change it
  in the popup to `http://127.0.0.1:8001`.
