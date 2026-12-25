param(
    [ValidateSet('host', 'docker')]
    [string]$Mode = 'host',
    [string]$BindHost = '127.0.0.1',
    [ValidateRange(1, 65535)]
    [int]$Port = 8000,
    [string]$Username = 'admin',
    [string]$Password = ''
)

$ErrorActionPreference = 'Stop'
Set-Location $PSScriptRoot
$env:TIMETRAVEL_PORT = "$Port"
$env:DJANGO_ALLOWED_HOSTS = "$BindHost,localhost,127.0.0.1"
$bootstrap = @('manage.py', 'init_admin', '--if-missing', '--password-stdin', '--username', $Username, '--port', "$Port")

function Assert-InstallerExit {
    if ($LASTEXITCODE -ne 0) { throw "Installation failed with exit code $LASTEXITCODE." }
}

if ($Mode -eq 'docker') {
    if (-not (Get-Command docker -ErrorAction SilentlyContinue)) {
        throw "Docker is not installed or not on PATH."
    }
    if (-not (Test-Path '.env')) { New-Item '.env' -ItemType File | Out-Null }
    docker compose build timetravel
    Assert-InstallerExit
    docker compose run --rm -T timetravel python manage.py migrate --noinput
    Assert-InstallerExit
    $Password | docker compose run --rm -T timetravel python @bootstrap
    Assert-InstallerExit
    docker compose up -d
    Assert-InstallerExit
    exit 0
}

if (-not (Test-Path ".venv")) {
    python -m venv .venv
    Assert-InstallerExit
}

$python = Join-Path $PSScriptRoot '.venv\Scripts\python.exe'
& $python -m pip install -r requirements.txt
Assert-InstallerExit
Push-Location frontend
try {
    npm ci --no-audit
    Assert-InstallerExit
    npm run build
    Assert-InstallerExit
} finally {
    Pop-Location
}

& $python manage.py migrate --noinput
Assert-InstallerExit
& $python manage.py collectstatic --noinput
Assert-InstallerExit
$Password | & $python @bootstrap
Assert-InstallerExit

Write-Host "Starting timetravel on http://${BindHost}:${Port}" -ForegroundColor Green
& $python manage.py runserver "${BindHost}:${Port}"
