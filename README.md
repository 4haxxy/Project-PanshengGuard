# PanshengGuard — Setup & Running Guide

GitHub Repository: https://github.com/4haxxy/Project-PanshengGuard

There are **two ways to run the project**:
- **Method 1:** Run locally using Python and Laravel.
- **Method 2:** Run using Docker and Cloudflare Tunnel to generate a public link.

## REQUIREMENTS

Install these first:
- Git: https://git-scm.com/
- Python 3.14. Python 3.15 does not work yet because spaCy has no release for it. With the Python install manager on Windows: `py install 3.14`
- PHP 8.4 or newer (the project runs on 8.5) and Composer
- Node.js is not needed. The site's CSS and JavaScript are plain files in `Laravel/phishing-frontend/public`.
- Docker Desktop (for Method 2)

## STEP 1 — DOWNLOAD THE PROJECT

Open PowerShell or your terminal:

```bash
git clone https://github.com/4haxxy/Project-PanshengGuard.git
cd Project-PanshengGuard
```

## STEP 2 — CONFIGURE THE LARAVEL ENVIRONMENT

Go into the Laravel project directory:

```bash
cd Laravel/phishing-frontend
```

Create your own `.env` file by copying `.env.example`:

```powershell
Copy-Item .env.example .env
```

**Important:** If `.env` already exists, don't overwrite it.

Generate a new Laravel application key:

```bash
php artisan key:generate
```

This generates the `APP_KEY` required by Laravel. Each team member should generate their own key rather than sharing yours.

If the project requires additional environment variables, configure them according to `.env.example`.

Return to the root project directory when finished:

```powershell
cd ../..
```

## METHOD 1 — RUN LOCALLY (WITHOUT DOCKER)

### Terminal 1 — Start the FastAPI backend

From the `Piton` directory, create the virtual environment with Python 3.14:

```powershell
py -3.14 -m venv .venv
```

Activate the virtual environment on Windows:

```powershell
.\.venv\Scripts\Activate.ps1
```

If PowerShell refuses to run the script, skip activation and use `.\.venv\Scripts\python.exe` wherever the steps below say `python`.

Install the Python dependencies using the project's `requirements.txt`, then download the spaCy English model. The API will not start without it:

```bash
python -m pip install -r requirements.txt
python -m spacy download en_core_web_sm
```

The first start also downloads the NLTK stopword list, so it needs an internet connection once.

Start the API:

```bash
python -m uvicorn main:app --reload --port 8000
```

Keep this terminal running.

### Terminal 2 — Start the Laravel frontend

From the `Laravel/phishing-frontend` directory, install PHP dependencies if necessary:

```bash
composer install
```

Create or update the database tables. Run this again whenever you pull code that adds a migration (Docker does it on every start):

```bash
php artisan migrate
```

Clear the cached views:

```bash
php artisan view:clear
```

Start Laravel:

```bash
php artisan serve --port=8001 --no-reload
```

Keep `--no-reload` on Windows with Laravel Herd. Without it the server fails to start with "Unable to start curl module".

Open the website:

http://127.0.0.1:8001

After changing Blade, CSS, or JavaScript files, refresh the browser using `Ctrl + F5`.

**Google sign-in:** needs `GOOGLE_CLIENT_ID`, `GOOGLE_CLIENT_SECRET` and `GOOGLE_REDIRECT_URI` in `.env` (see `.env.example`), from an OAuth client in Google Cloud Console. Without them, sign in with email and password. Open the site on the same host that `GOOGLE_REDIRECT_URI` uses. `127.0.0.1` and `localhost` do not share cookies, and the sign-in check fails with "Google sign-in expired" if you start on one and Google sends you back to the other.

## METHOD 2 — RUN USING DOCKER + CLOUDFLARE

This method runs the configured application services in Docker and uses Cloudflare Tunnel to provide a public URL.

### 1. Install Docker Desktop

Download it here:

https://www.docker.com/products/docker-desktop/

Open Docker Desktop and wait until the Docker Engine is running.

If Windows reports that virtualization features are disabled, enable the required Windows features and restart your computer as instructed by Docker.

### 2. Configure environment files

Make sure the required environment files exist:

- `Laravel/phishing-frontend/.env` — must contain a valid `APP_KEY`.
- `Piton/.env` — optional if VirusTotal integration is not being used; configure `VIRUSTOTAL_API_KEY` if required.

For the Laravel key, follow the setup in Step 2 above.

### 3. Start Docker

Return to the project root directory and run:

```powershell
docker compose up -d --build
```

Alternatively, if the project's startup script is available:

```powershell
powershell -ExecutionPolicy Bypass -File .\docker-start.ps1
```

The first build may take several minutes.

Check the containers:

```powershell
docker compose ps
```

Local website:

http://127.0.0.1:8001

The startup script may also display a public Cloudflare URL ending in `.trycloudflare.com`.

**Note:** The public URL can change when the tunnel restarts. To find the current URL, check:

```powershell
docker compose logs cloudflared
```

### Useful Docker commands

```powershell
docker compose up -d --build
docker compose down
docker compose ps
docker compose logs web
docker compose logs piton
docker compose logs cloudflared
docker compose restart piton
```

- After editing application code, rebuild or restart the relevant services as needed.
- After retraining the model, rebuild the `piton` service if the updated model files need to be copied into the Docker image.
- Stop local Uvicorn and Laravel servers before starting Docker if they are already using ports 8000 and 8001.

## METHOD 3 — RUN ON THE MINI PC AT pansheng.my

This is how the project runs on the mini PC: without Docker, served at https://pansheng.my through a Cloudflare tunnel.

Already set up on the mini PC:
- the Python virtual environment in `Piton/.venv` (see Method 1)
- `cloudflared`, with a tunnel named `pansheng` that sends `pansheng.my` and `www.pansheng.my` to `http://127.0.0.1:8001`. Its settings are in `%USERPROFILE%\.cloudflared\config.yml`.
- a **PanshengGuard** shortcut in the Windows Startup folder, which runs `start-pansheng.ps1` at sign-in

To start or stop everything by hand, from the project folder:

```powershell
powershell -ExecutionPolicy Bypass -File .\start-pansheng.ps1
powershell -ExecutionPolicy Bypass -File .\stop-pansheng.ps1
```

- After changing Python code or retraining the model, stop and start again. Laravel changes (PHP, Blade, CSS, JS) apply without a restart.
- Before running the servers yourself as in Method 1, run `stop-pansheng.ps1`, because both use ports 8000 and 8001.
- Each service writes to the `logs` folder.
- `APP_DEBUG=false` in `.env`, so visitors never see error details. They are still written to `storage/logs/laravel.log`.
- For Google sign-in on the public site, add `https://pansheng.my/auth/google/callback` in Google Cloud Console and set `GOOGLE_REDIRECT_URI` to it.

## CHROME EXTENSION SETUP

Users of the public site install it from https://pansheng.my/extension: **Download extension**, then the steps on that page. The zip is built from the `extension` folder on every download, and the home page and the extension section of Settings link there.

To load it from the project instead, for development:

1. Open `chrome://extensions`.
2. Enable Developer mode.
3. Click **Load unpacked** and select the project's `extension` folder.
4. Open the website at `http://127.0.0.1:8001/profile`.
5. Generate and copy the extension token.
6. Click the PanshengGuard extension icon.
7. Open Settings, paste the token, and save.
8. Click Test Connection and confirm that it reports a successful connection.
9. Reload the extension and refresh the Gmail tab if necessary.

The extension connects to `https://pansheng.my` by default. When you run the site locally (Method 1 or 2), set the server address in Settings to `http://127.0.0.1:8001`.

**Full check.** With **Full check in Gmail** on (the default, in the popup's Settings), the scan button asks Gmail for the original message (the same file as **⋮ More → Download message**) and sends it to `POST /api/extension/analyze-eml`. It is analysed like an uploaded `.eml` file (see below): attachments, PDFs, QR codes and SPF/DKIM/DMARC, with the same serious-warning box at the top of the banner. If Gmail does not hand the file over, the email is over 10 MB, or the switch is off, the scan uses the text on the page and the banner says **Checked the text only**. With **Check with VirusTotal** on (also the default), links and attachment fingerprints are checked with VirusTotal, within its free limit of four checks a minute. See `extension/README.md`.

## ON A PHONE

Chrome extensions do not run on phones, so the site itself installs as an app (a PWA). https://pansheng.my/app explains it to users:

- **Android:** install from Chrome, then in the Gmail app select an email's text and **Share** it to PanshengGuard. It arrives in the scanner, ready for **Analyze email**.
- **iPhone:** **Add to Home Screen** from Safari, copy the email, and use **Paste** in the scanner. iOS does not let home-screen apps receive shares.

How it is wired:
- `public/manifest.json` makes the site installable and registers the share target.
- `public/icons/` holds the app icons, rendered from `public/favicon.svg`.
- `POST /share` receives the shared text and pre-fills the scanner. It never runs an analysis itself, which is why it can skip the CSRF check.

## EVIDENCE REPORT (CHAIN OF CUSTODY)

Every scan, from the website or the extension, is recorded as evidence:

- **Evidence hash:** SHA-256 of the email as received (line endings normalised to LF, ends trimmed). The full email is still not stored. The hash lets whoever holds the original prove it is the email that was analysed.
- **Seal:** SHA-256 over the stored findings (verdict, scores, techniques, VirusTotal results, evidence hash). If the database row is edited later, the recomputed seal no longer matches.
- **Custody log:** an append-only list of what happened to the evidence (acquired, analysed, sealed, report exported, printed report verified). Each entry hashes the entry before it, and the first entry points at the seal, so changing or deleting any entry breaks the chain from that point.

Signed-in users download a PDF from the result page or from **History → a scan → Evidence & chain of custody**. The PDF has the case details, evidence hash, findings, custody log, integrity checks, a handover signature block, and a QR code. The QR code opens the public page `/verify/{token}`. That page recomputes every hash, confirms the printed report's export entry is still in the chain, and lets the visitor paste the original email to compare SHA-256 in the browser. It does not show the email excerpt or the owner's email address.

Scans made before this feature have no evidence hash. They are sealed the first time someone asks for their report, and the report says so.

The report follows the evidence-handling principles of ISO/IEC 27037 (identify, collect, acquire, preserve). It is a prototype and is not certified as legal evidence. Code: `app/Services/EvidenceLedger.php`, `app/Http/Controllers/EvidenceReportController.php`, `resources/views/reports/evidence.blade.php`.

## SHARING A WARNING

Every report has a **Warn your family and friends** panel (**Share this result** for a legitimate email). It sits at the top of the report for phishing or suspicious emails and at the bottom otherwise. The panel holds a ready-made message in Malay or English (**BM / EN**). The message gives the masked subject, the score, up to five warning signs (lookalike or flagged domains, QR-code links, failed sender checks, dangerous attachments, the manipulation tactics), what to do, and the NSRC 997 scam hotline. Domains are "defanged" (`example[.]com`, as security teams write them) so nobody in a group chat opens one by tapping. The text is editable before it is sent with **WhatsApp** (`wa.me`), the phone's **Share…** menu, or **Copy text**. Code: `app/Support/ShareMessage.php`, `resources/views/partials/share-panel.blade.php`, `public/js/share.js`.

## UPLOADING THE ORIGINAL EMAIL (.eml)

Pasted text carries only what the reader sees. The scanner also accepts the original email file, up to 10 MB. In Gmail: open the email, then **⋮ More** → **Download message**. Drop the file on the scanner or choose it under **Or upload the original email (.eml)**. Sample files are in `demo-emails/`.

The file goes to `POST /api/analyze-eml` (`Piton/eml.py`). The same text analysis runs on the subject and readable body, and the report gains an **Email file** section:

- **Sender checks:** SPF, DKIM and DMARC as the receiving mail server recorded them (`Authentication-Results`), replies going to a different domain, the sending server's domain and IP.
- **Attachments:** name, type, size and SHA-256 of each one. Warnings cover program and script files, double extensions (`invoice.pdf.exe`), Office macros, web-page attachments, archives (including password-protected zips and dangerous files inside zips), files whose first bytes do not match their name, and right-to-left characters hiding the real extension. VirusTotal is asked about each attachment's hash. **Files are never opened, run or uploaded anywhere.**
- **Inside PDF attachments** (`pypdf`, structure only, never rendered): the links a reader would click (link annotations) and links written out in the text of the first pages. They join the email's other links, labelled "Inside file.pdf". Also flags what malware analysts' `pdfid` looks for: JavaScript, Launch actions and embedded files, plus password-protected PDFs whose contents cannot be checked. The raw-byte search skips stream contents, so compressed data that happens to contain `/JS` raises no false alarm. Each PDF gets at most four seconds.
- **Pictures:** QR codes are decoded with OpenCV. A link inside one joins the email's other links for VirusTotal, the lookalike check and Threat intelligence, marked "From a QR code". A payment QR code (DuitNow/EMV) is flagged. An email that is almost all pictures is flagged too, because that is how scams get past text filters.
- When the file or the links show serious warning signs (a lookalike or VirusTotal-flagged link from the text, a QR code or a PDF, a dangerous attachment, a failed sender check, a picture-only email), a banner above the report says so, **even when the text model scored the words as harmless**. The model and its verdict are unchanged. A lookalike link raises the banner for pasted text too. The Gmail extension's full check sends the same file and shows the same warnings (see CHROME EXTENSION SETUP).

For the evidence report, the SHA-256 covers the whole file byte for byte. The verification page checks a chosen file, and the PDF lists each attachment as a sub-item (E-01.1, E-01.2, ...) with its own hash. The file itself is not stored.

PHP's default upload limit is 2 MB, so `Laravel/phishing-frontend/php-ini/pansheng.ini` raises it for this site only. `start-pansheng.ps1` loads it through `PHP_INI_SCAN_DIR`, and the Docker image copies it into `conf.d`. When running Laravel by hand (Method 1), start it the same way to accept files over 2 MB: `$env:PHP_INI_SCAN_DIR = "$PWD\php-ini"; php artisan serve --port=8001 --no-reload`.

## ADMIN PANEL

Admin rights are granted only from the command line, never from a page on the site. From `Laravel/phishing-frontend`:

```bash
php artisan pansheng:admin someone@example.com           # make an account an administrator
php artisan pansheng:admin someone@example.com --revoke  # take the rights away
```

The account must already exist, so sign in once first. An **Admin** link then appears in the menu, at `/admin`. Everyone else gets a 404 there.

- **Overview:** cases, phishing rate, users and sealed evidence; analyses per day for 30 days; where cases come from (website, extension, or from before evidence capture); tactics seen; the domains VirusTotal flagged most; the most common red flags.
- **System health:** whether the detection API answers, with the model, feature count, threshold and training date it reports from `/api/health`. VirusTotal: whether a key is set, and whether recent link checks got an answer. It is judged from stored scans, so the page never uses up the free quota. Also database size, PHP and Laravel versions, debug mode and free disk.
- **Threat intel:** found by comparing every stored analysis. Nothing extra is collected: it reads the masked excerpt, the word list the model read (`clean_tokens`) and the link results.
  - **Campaigns:** the same phishing email reported more than once. Scans are compared by TF-IDF cosine similarity of their word lists. A scan joins the campaign whose centre it is at least 60% similar to, so two different emails are not chained together through a third. A group is shown once any report in it was classified phishing. Each campaign shows reports, distinct reporters (users and guest sessions), first and last seen, key words, brands, bad links and its cases. **Verdicts disagree** marks a campaign the model classified differently across reports: worth a manual review, and possibly an attempt to slip past the model.
  - **Impersonated brands:** Malaysian banks, e-wallets, couriers, government agencies, telcos and online services named in each email, from `config/brands.php`. Add a brand there and nothing else needs to change. **Lookalike domains** are link hosts that point at a brand without being its real domain: `maybank2u-secure.example`, or a misspelling one letter away such as `maybannk2u-secure.com`. Shows phishing and total mentions, an 8-week trend per brand, and totals by sector.
  - **Indicators:** the domains VirusTotal flagged most, and the most common red flags.
  - A case page names its campaign and brands. The overview shows the top campaigns and brands.
  - Users see it too. The **Threat intelligence** section of every report shows:
    - **Seen on PanshengGuard:** how many times a similar email was reported, by how many people and since when, as counts only.
    - The brands the email uses, with a warning when a link imitates one.
    - Every domain the email links to: VirusTotal's verdict, lookalike, on the trusted list, or unknown. It also says why links were not checked when they were not (the Gmail extension skips VirusTotal to stay within the free quota).
    - The API returns each linked host (`links` in `/api/analyze`) and the site stores the domains only (`scans.link_hosts`), never the path or query, which can hold one-time tokens. The list is part of the evidence seal.
- **Evidence integrity:** **Run integrity check** recomputes the seal and custody chain of every sealed case and lists any that fail. To show it working, change a scan's `label` in `database.sqlite` with DB Browser for SQLite, then run the check.
- **Cases:** every analysis from every user and guest, with filters, an integrity badge per row, and a case page with the findings, masked excerpt, hashes and custody log. Opening a case adds a **Viewed by administrator** entry to that case's custody log, which the owner sees in their history and on the PDF. Older scans that were never sealed are sealed retrospectively the first time an admin opens them, so the access can be recorded.
- **Users:** accounts with case counts, last activity and extension status. Admins can revoke an extension token, disable an account (signed out everywhere, cannot sign in with password or Google, extension calls get 403), and re-enable it. Administrator accounts cannot be disabled from the panel.
- **Session security:** an administrator is signed out after 15 minutes without activity (`ADMIN_IDLE_MINUTES` in `.env`; set it to 1 for a demonstration). It is enforced on the server, on every page of the site. Admin pages count scrolling and typing as activity, show a countdown with **Stay signed in** in the last minute, and go to the sign-in page when time runs out, so admin data is not left on an unattended screen. After signing in again you return to the page you were on. Administrators never keep a "remember me" login, whether they ticked the box or used Google, and a remember-me cookie never signs an admin in. Each automatic sign-out is written to the audit log.
- **Audit log:** every admin action (opening a case, integrity checks, token revocations, disabling and enabling accounts, admin rights granted from the command line). Hash-chained like the custody log, and verified each time the page opens.

Code: `app/Http/Controllers/Admin/`, `app/Services/AdminAudit.php`, `app/Services/SystemHealth.php`, `app/Services/ThreatIntel.php`, `app/Support/BrandDetector.php`, `config/brands.php`, `resources/views/admin/`.

