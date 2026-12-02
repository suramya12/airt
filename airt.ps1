# AIRT launcher (Windows). Runs from any working directory; paths are relative to the kit.
$ErrorActionPreference = 'Stop'
$kit = Split-Path -Parent $MyInvocation.MyCommand.Path
$py = Join-Path $kit '.venv\Scripts\python.exe'
if (-not (Test-Path -LiteralPath $py)) {
    Write-Output '{"error": "AIRT is not set up on this machine. Run .\\setup.ps1 once.", "code": "not_installed"}'
    exit 2
}
$env:PYTHONIOENCODING = 'utf-8'
$env:PYTHONPATH = $kit
$env:AIRT_KIT_ROOT = $kit
$browsers = Join-Path $kit '.browsers'
if (Test-Path -LiteralPath $browsers -PathType Container) { $env:PLAYWRIGHT_BROWSERS_PATH = $browsers }
& $py -m airt @args
exit $LASTEXITCODE
