# Stop PanshengGuard on this PC: the detection API, the website and the
# Cloudflare tunnel, whether start-pansheng.ps1 or a VS Code terminal started them.
#
#   powershell -ExecutionPolicy Bypass -File .\stop-pansheng.ps1
#
# To restart after changing Python code, run this, then start-pansheng.ps1.
# Changes to Laravel (PHP, Blade, CSS, JS) need no restart.

$running = Get-CimInstance Win32_Process | Where-Object {
    $cmd = $_.CommandLine
    $cmd -and (
        $cmd -match 'uvicorn\s+main:app' -or
        $cmd -match 'artisan"?\s+serve' -or
        $cmd -match '-S\s+127\.0\.0\.1:8001' -or
        $cmd -match 'tunnel\s+run\s+pansheng'
    )
}

if (-not $running) {
    'PanshengGuard was not running.'
} else {
    $running | ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }
    "PanshengGuard stopped ($(@($running).Count) processes)."
}
