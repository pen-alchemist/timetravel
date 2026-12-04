param(
    [ValidateSet('host', 'docker')]
    [string]$Mode = 'host',
    [string]$BindHost = '127.0.0.1',
    [int]$Port = 8000,
    [string]$Username = 'admin',
    [string]$Password = ''
)

$ErrorActionPreference = 'Stop'
Write-Host "timetravel Installer ($Mode mode)" -ForegroundColor Cyan

if ($Mode -eq 'docker') {
    if (-not (Get-Command docker -ErrorAction SilentlyContinue)) {
        throw "Docker is not installed or not on PATH."
    }
    docker compose up -d --build
    exit 0
}

if (-not (Test-Path ".venv")) {
    python -m venv .venv
}

& .\.venv\Scripts\python.exe -m pip install -r requirements.txt
Push-Location frontend
npm install
npm run build
Pop-Location

& .\.venv\Scripts\python.exe manage.py makemigrations api --noinput
& .\.venv\Scripts\python.exe manage.py migrate --noinput
if ($Password) {
    & .\.venv\Scripts\python.exe manage.py init_admin --username $Username --password $Password --port $Port
} else {
    & .\.venv\Scripts\python.exe manage.py init_admin --username $Username --port $Port
}

Write-Host "Starting timetravel on http://${BindHost}:${Port}" -ForegroundColor Green
& .\.venv\Scripts\python.exe manage.py runserver "${BindHost}:${Port}"
