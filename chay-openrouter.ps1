# Backward-compatible launcher name. Provider settings are read from .env.
& (Join-Path $PSScriptRoot "chay-server.ps1")
exit $LASTEXITCODE
