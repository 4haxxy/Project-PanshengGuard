# Start PanshengGuard on this PC: the detection API, the website, and the
# Cloudflare tunnel that serves the website at https://pansheng.my.
#
#   powershell -ExecutionPolicy Bypass -File .\start-pansheng.ps1
#
# Anything already running is left alone, so running it twice is harmless.
# Windows also runs it at sign-in, from a shortcut in the Startup folder.
# Each service writes its output to logs\ next to this script.

$root = $PSScriptRoot
$logs = Join-Path $root 'logs'
New-Item -ItemType Directory -Force -Path $logs | Out-Null

function Test-Listening([int] $port) {
    [bool](Get-NetTCPConnection -LocalPort $port -State Listen -ErrorAction SilentlyContinue)
}

function Start-Hidden($file, $arguments, $workdir, $name) {
    Start-Process -FilePath $file -ArgumentList $arguments -WorkingDirectory $workdir -WindowStyle Hidden `
        -RedirectStandardOutput (Join-Path $logs "$name.log") `
        -RedirectStandardError (Join-Path $logs "$name.err.log")
}

# 1. Detection API (FastAPI). Listens on 127.0.0.1 only: the website calls it,
#    the internet never does.
if (Test-Listening 8000) {
    'API     : already running'
} else {
    Start-Hidden (Join-Path $root 'Piton\.venv\Scripts\python.exe') `
        @('-m', 'uvicorn', 'main:app', '--host', '127.0.0.1', '--port', '8000') `
        (Join-Path $root 'Piton') 'api'
    'API     : started on http://127.0.0.1:8000'
}

# 2. Website (Laravel). PHP comes from Laravel Herd; PHP_BINARY is the real
#    php.exe behind Herd's php.bat wrapper. --no-reload keeps the full
#    environment: without it, artisan serve strips Windows variables from the
#    PHP server and it dies with "Unable to start curl module".
#    PHP_INI_SCAN_DIR adds Laravel\phishing-frontend\php-ini\pansheng.ini (larger
#    uploads, for .eml files) to this website's PHP only.
if (Test-Listening 8001) {
    'Website : already running'
} else {
    $env:PHP_INI_SCAN_DIR = Join-Path $root 'Laravel\phishing-frontend\php-ini'
    $php = & php -r 'echo PHP_BINARY;'
    Start-Hidden $php @('artisan', 'serve', '--host=127.0.0.1', '--port=8001', '--no-reload') `
        (Join-Path $root 'Laravel\phishing-frontend') 'web'
    'Website : started on http://127.0.0.1:8001'
}

# 3. Cloudflare tunnel. Its settings are in %USERPROFILE%\.cloudflared\config.yml.
if (Get-Process cloudflared -ErrorAction SilentlyContinue) {
    'Tunnel  : already running'
} else {
    Start-Hidden "${env:ProgramFiles(x86)}\cloudflared\cloudflared.exe" @('tunnel', 'run', 'pansheng') $root 'tunnel'
    'Tunnel  : started for https://pansheng.my'
}
