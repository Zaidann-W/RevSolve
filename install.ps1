$ErrorActionPreference = "Stop"
Set-Location -LiteralPath $PSScriptRoot

$pythonCommand = $null
$pythonPrefix = @()

if (Get-Command py -ErrorAction SilentlyContinue) {
    & py -3 -c "import sys; raise SystemExit(0 if sys.version_info >= (3, 11) else 1)" 2>$null
    if ($LASTEXITCODE -eq 0) {
        $pythonCommand = "py"
        $pythonPrefix = @("-3")
    }
}

if (-not $pythonCommand -and (Get-Command python -ErrorAction SilentlyContinue)) {
    & python -c "import sys; raise SystemExit(0 if sys.version_info >= (3, 11) else 1)" 2>$null
    if ($LASTEXITCODE -eq 0) {
        $pythonCommand = "python"
    }
}

if (-not $pythonCommand) {
    Write-Error "Python 3.11+ tidak ditemukan. Pasang dari https://www.python.org/downloads/ lalu coba lagi."
    exit 1
}

if (-not (Test-Path ".venv\Scripts\python.exe")) {
    & $pythonCommand @pythonPrefix -m venv .venv
}

& .\.venv\Scripts\python.exe -m pip install --upgrade pip
& .\.venv\Scripts\python.exe -m pip install -e ".[analysis]"

Write-Host ""
Write-Host "RevSolve siap dipakai."
Write-Host "Jalankan: .\revsolve.cmd --help"
