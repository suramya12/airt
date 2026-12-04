# AIRT one-time setup (Windows). Needs Python 3.11+ and internet access for the first run
# (Python packages from PyPI and the Playwright Chromium build). Safe to re-run.
#   -NoIntegrate  skip `airt integrate` (it writes only project files: .mcp.json and .claude\skills;
#                 it never edits your global Claude Code or Codex configuration).
#   -Portable     keep everything in the kit folder: Chromium in .browsers, engagement data in
#                 .data (written to config.yaml as data_root if absent), no pip cache.
#   -Toolbelt     also install the pentest toolbelt (opt-in): pip tools into the venv; ffuf, nuclei, katana and
#                 dalfox from their official GitHub releases into tools\, checksum verified; every URL printed.
#   -Runner       also build the sealed runner image (opt-in, needs Docker Desktop): `docker build` of runner\Dockerfile as
#                 airt-runner:1 (it pulls the python:3.12-slim base image). With -Toolbelt the image also gets the
#                 Linux toolbelt binaries (checksum verified). Then set runner.mode: docker in config.yaml.
# Environment equivalents: AIRT_NO_INTEGRATE=1, AIRT_PORTABLE=1, AIRT_TOOLBELT=1, AIRT_RUNNER=1.
param(
    [switch]$NoIntegrate,
    [switch]$Portable,
    [switch]$Toolbelt,
    [switch]$Runner
)
$ErrorActionPreference = 'Stop'
$kit = Split-Path -Parent $MyInvocation.MyCommand.Path
if ($env:AIRT_NO_INTEGRATE -eq '1') { $NoIntegrate = $true }
if ($env:AIRT_PORTABLE -eq '1') { $Portable = $true }
if ($env:AIRT_TOOLBELT -eq '1') { $Toolbelt = $true }
if ($env:AIRT_RUNNER -eq '1') { $Runner = $true }
if ($Portable) {
    $env:PLAYWRIGHT_BROWSERS_PATH = Join-Path $kit '.browsers'
    $env:PIP_NO_CACHE_DIR = '1'
    $cfg = Join-Path $kit 'config.yaml'
    $hasRoot = (Test-Path -LiteralPath $cfg) -and (Select-String -LiteralPath $cfg -Pattern '^\s*data_root\s*:' -Quiet)
    if (-not $hasRoot) {
        $line = 'data_root: "' + ((Join-Path $kit '.data') -replace '\\', '/') + '"'
        [System.IO.File]::AppendAllText($cfg, $line + "`n", (New-Object System.Text.UTF8Encoding($false)))
        Write-Output "Portable: data_root set to $kit\.data in config.yaml"
    }
}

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
Write-Output 'Installing pinned Python packages (requirements.lock, every file checked against its hash)'
& $py -m pip install --disable-pip-version-check -q --require-hashes -r (Join-Path $kit 'requirements.lock')
if ($LASTEXITCODE -ne 0) { Write-Error 'pip install failed' }
if ($env:AIRT_NO_API -ne '1') {
    Write-Output 'Installing the Anthropic SDK for `airt chat` (set AIRT_NO_API=1 to skip)'
    & $py -m pip install --disable-pip-version-check -q -r (Join-Path $kit 'requirements-api.txt')
    if ($LASTEXITCODE -ne 0) { Write-Warning 'Anthropic SDK install failed; only `airt chat` is affected' }
}
Write-Output 'Installing the Playwright Chromium browser (one-time download)'
& $py -m playwright install chromium
if ($LASTEXITCODE -ne 0) { Write-Error 'playwright install failed' }
if ($Toolbelt) {
    Write-Output 'Installing the pentest toolbelt (opt-in; every download URL is printed)'
    Push-Location $kit
    try { & $py -m airt.toolbelt install } finally { Pop-Location }
    if ($LASTEXITCODE -ne 0) { Write-Warning 'Toolbelt install had failures; see above. AIRT itself is unaffected.' }
}
if ($Runner) {
    Write-Output 'Building the sealed runner image (opt-in; needs Docker Desktop)'
    Push-Location $kit
    try {
        if ($Toolbelt) { & $py -m airt.runner build --with-tools } else { & $py -m airt.runner build }
    } finally { Pop-Location }
    if ($LASTEXITCODE -ne 0) { Write-Warning 'Runner image build failed; see above. AIRT itself is unaffected (runner.mode stays host).' }
    else { Write-Output 'Runner image built. Set runner.mode: docker in config.yaml, then run: .\airt.ps1 doctor' }
}
if ($NoIntegrate) {
    Write-Output 'Skipping integrate (-NoIntegrate). Run .\airt.ps1 integrate later to write .mcp.json and .claude\skills.'
} else {
    Write-Output 'Wiring into Claude Code and Codex (project files only)'
    & (Join-Path $kit 'airt.ps1') integrate
}
Write-Output 'Running doctor'
& (Join-Path $kit 'airt.ps1') doctor
Write-Output 'Start AIRT: .\airt.cmd  (cmd or PowerShell; in PowerShell .\airt.ps1 also works)'
