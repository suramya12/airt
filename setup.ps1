# AIRT one-time setup (Windows). Needs Python 3.11+ and internet access for the first run
# (Python packages from PyPI and the Playwright Chromium build). Safe to re-run.
$ErrorActionPreference = 'Stop'
$kit = Split-Path -Parent $MyInvocation.MyCommand.Path

function Find-Python {
    foreach ($c in @(@('py', '-3'), @('python'), @('python3'))) {
        $exe = Get-Command $c[0] -ErrorAction SilentlyContinue
        if (-not $exe) { continue }
        $pyArgs = @($c | Select-Object -Skip 1)
        $v = & $c[0] @pyArgs -c "import sys; print('%d.%d' % sys.version_info[:2])" 2>$null
        if ($LASTEXITCODE -eq 0 -and $v -and [version]$v -ge [version]'3.11') { return , $c }
    }
    return $null
}

$venv = Join-Path $kit '.venv'
$py = Join-Path $venv 'Scripts\python.exe'
if (-not (Test-Path -LiteralPath $py)) {
    $base = Find-Python
    if (-not $base) { Write-Error 'Python 3.11 or newer was not found. Install it from python.org, then re-run setup.ps1.' }
    Write-Output "Creating virtual environment in $venv"
    $baseArgs = @($base | Select-Object -Skip 1) + @('-m', 'venv', $venv)
    & $base[0] @baseArgs
    if ($LASTEXITCODE -ne 0) { Write-Error 'venv creation failed' }
}
Write-Output 'Installing pinned Python packages (requirements.lock)'
& $py -m pip install --disable-pip-version-check -q -r (Join-Path $kit 'requirements.lock')
if ($LASTEXITCODE -ne 0) { Write-Error 'pip install failed' }
if ($env:AIRT_NO_API -ne '1') {
    Write-Output 'Installing the Anthropic SDK for `airt chat` (set AIRT_NO_API=1 to skip)'
    & $py -m pip install --disable-pip-version-check -q -r (Join-Path $kit 'requirements-api.txt')
    if ($LASTEXITCODE -ne 0) { Write-Warning 'Anthropic SDK install failed; only `airt chat` is affected' }
}
Write-Output 'Installing the Playwright Chromium browser (one-time download)'
& $py -m playwright install chromium
if ($LASTEXITCODE -ne 0) { Write-Error 'playwright install failed' }
Write-Output 'Wiring into Claude Code and Codex'
& (Join-Path $kit 'airt.ps1') integrate
Write-Output 'Running doctor'
& (Join-Path $kit 'airt.ps1') doctor
