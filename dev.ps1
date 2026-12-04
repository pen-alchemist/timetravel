<#
.SYNOPSIS
    Start the timetravel backend and frontend together.

.DESCRIPTION
    Creates the virtualenv and installs dependencies on first run, applies
    migrations, then launches Django on 127.0.0.1:8000 and Vite on
    127.0.0.1:5173. Ctrl+C stops both.

    Both servers bind the literal IPv4 loopback address rather than the name
    "localhost": on Windows that name resolves to ::1 first, and a server
    listening only on 127.0.0.1 is then unreachable from the browser.

.EXAMPLE
    .\dev.ps1
    .\dev.ps1 -SkipInstall
#>
[CmdletBinding()]
param(
    [switch]$SkipInstall,
    [int]$ApiPort = 8000,
    [int]$WebPort = 5173
)

$ErrorActionPreference = 'Stop'
$root = $PSScriptRoot
Set-Location $root

$python = Join-Path $root '.venv\Scripts\python.exe'

if (-not (Test-Path $python)) {
    Write-Host '==> Creating virtual environment (.venv)' -ForegroundColor Cyan
    python -m venv .venv
}

if (-not $SkipInstall) {
    Write-Host '==> Installing Python dependencies' -ForegroundColor Cyan
    & $python -m pip install -q -r requirements.txt

    if (-not (Test-Path (Join-Path $root 'frontend\node_modules'))) {
        Write-Host '==> Installing frontend dependencies' -ForegroundColor Cyan
        Push-Location (Join-Path $root 'frontend')
        npm install --no-audit --no-fund
        Pop-Location
    }
}

Write-Host '==> Applying migrations' -ForegroundColor Cyan
& $python manage.py migrate --noinput | Out-Null

# Touching settings generates .secrets/api_token before Vite reads it.
& $python -c "import os,django;os.environ.setdefault('DJANGO_SETTINGS_MODULE','backend.settings');django.setup()" | Out-Null

$jobs = @()
try {
    Write-Host "==> Starting Django API on http://127.0.0.1:$ApiPort" -ForegroundColor Green
    $api = Start-Process -FilePath $python `
        -ArgumentList 'manage.py', 'runserver', "127.0.0.1:$ApiPort", '--noreload' `
        -WorkingDirectory $root -PassThru -NoNewWindow
    $jobs += $api

    # Wait for the API to actually answer before starting the frontend, so a
    # backend that dies on startup is reported here instead of showing up as
    # "API offline" in the browser with no explanation.
    $ready = $false
    foreach ($attempt in 1..30) {
        if ($api.HasExited) { break }
        try {
            Invoke-WebRequest "http://127.0.0.1:$ApiPort/api/health/" -UseBasicParsing -TimeoutSec 2 | Out-Null
            $ready = $true; break
        }
        catch {
            # 403 means it is up and enforcing the token - that counts as ready.
            if ($_.Exception.Response -and [int]$_.Exception.Response.StatusCode -eq 403) { $ready = $true; break }
        }
        Start-Sleep -Milliseconds 500
    }
    if (-not $ready) {
        throw "The API did not come up on port $ApiPort. Run '.\.venv\Scripts\python.exe manage.py runserver' directly to see why."
    }

    Write-Host "==> Starting Vite dev server on http://127.0.0.1:$WebPort" -ForegroundColor Green
    Write-Host ''
    Write-Host "    Open http://127.0.0.1:$WebPort in your browser." -ForegroundColor Yellow
    Write-Host '    Press Ctrl+C to stop both servers.' -ForegroundColor Yellow
    Write-Host ''

    $web = Start-Process -FilePath 'npm.cmd' `
        -ArgumentList 'run', 'dev', '--', '--port', "$WebPort" `
        -WorkingDirectory (Join-Path $root 'frontend') -PassThru -NoNewWindow
    $jobs += $web

    # Wait on *both*. Waiting only on Vite meant a backend crash left the page
    # up and silently proxying to nothing, with the launcher none the wiser.
    while ($true) {
        if ($api.HasExited) {
            Write-Host "==> The API exited (code $($api.ExitCode)); stopping the frontend." -ForegroundColor Red
            break
        }
        if ($web.HasExited) {
            Write-Host "==> The frontend exited (code $($web.ExitCode)); stopping the API." -ForegroundColor Red
            break
        }
        Start-Sleep -Seconds 1
    }
}
finally {
    Write-Host ''
    Write-Host '==> Shutting down' -ForegroundColor Cyan
    foreach ($p in $jobs) {
        if ($p -and -not $p.HasExited) {
            try { Stop-Process -Id $p.Id -Force -ErrorAction Stop } catch {}
        }
    }
}
