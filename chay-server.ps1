# ScamShield server launcher - provider is selected in .env
$ErrorActionPreference = "Stop"
Set-Location -LiteralPath $PSScriptRoot

$envFile = Join-Path $PSScriptRoot ".env"
$envExample = Join-Path $PSScriptRoot ".env.example"
if (-not (Test-Path -LiteralPath $envFile)) {
    if (-not (Test-Path -LiteralPath $envExample)) {
        throw "Khong tim thay .env.example."
    }
    Copy-Item -LiteralPath $envExample -Destination $envFile
    Write-Host "Da tao .env. Hay dien GROQ_API_KEY, ANTHROPIC_API_KEY va ADMIN_KEY truoc khi su dung AI." -ForegroundColor Yellow
    Write-Host "Neu da dien xong, chay lai launcher." -ForegroundColor Yellow
    notepad $envFile
    exit 0
}

$python = Join-Path $PSScriptRoot ".venv\Scripts\python.exe"
if (-not (Test-Path -LiteralPath $python)) {
    Write-Host "Chua co .venv, dang tao moi truong Python..." -ForegroundColor Yellow
    python -m venv (Join-Path $PSScriptRoot ".venv")
    if ($LASTEXITCODE -ne 0) { throw "Khong tao duoc .venv." }
}
if (-not (Test-Path -LiteralPath $python)) {
    throw "Khong tim thay Python trong .venv. Hay cai Python 3 truoc."
}

Write-Host "Dang kiem tra thu vien..." -ForegroundColor Yellow
& $python -m pip install -r (Join-Path $PSScriptRoot "requirements.txt")
if ($LASTEXITCODE -ne 0) { throw "Khong cai duoc thu vien server." }

Write-Host ""
Write-Host "ScamShield AI provider va fallback duoc doc tu file .env." -ForegroundColor Green
Write-Host "Trang quan tri: http://127.0.0.1:8000/admin"
Write-Host "Kiem tra dich vu: http://127.0.0.1:8000/health"
Write-Host "Nhan Ctrl+C de dung server."
Write-Host ""

& $python (Join-Path $PSScriptRoot "server.py")
if ($LASTEXITCODE -ne 0) {
    throw "Server da dung voi ma loi $LASTEXITCODE."
}
