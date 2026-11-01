# PanshengGuard — Setup & Running Guide

GitHub Repository: https://github.com/zuzuus/PanshengGuard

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
git clone https://github.com/zuzuus/PanshengGuard.git
cd PanshengGuard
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
7. Open Connection Settings, paste the token, and save.
8. Click Test Connection and confirm that it reports a successful connection.
9. Reload the extension and refresh the Gmail tab if necessary.

The extension connects to `https://pansheng.my` by default. When you run the site locally (Method 1 or 2), set the server address in Connection settings to `http://127.0.0.1:8001`.

## ON A PHONE

Chrome extensions do not run on phones, so the site itself installs as an app (a PWA). https://pansheng.my/app explains it to users:

- **Android:** install from Chrome, then in the Gmail app select an email's text and **Share** it to PanshengGuard. It arrives in the scanner, ready for **Analyze email**.
- **iPhone:** **Add to Home Screen** from Safari, copy the email, and use **Paste** in the scanner. iOS does not let home-screen apps receive shares.

How it is wired:
- `public/manifest.json` makes the site installable and registers the share target.
- `public/icons/` holds the app icons, rendered from `public/favicon.svg`.
- `POST /share` receives the shared text and pre-fills the scanner. It never runs an analysis itself, which is why it can skip the CSRF check.

