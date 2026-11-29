# Builds the AEGIS Studio desktop installer: dist/installer/AEGIS-Studio-Setup-<version>.exe (+ .sha256).
# Steps: CLI exe (build_exe.ps1, which also writes version_info.txt) -> desktop app folder (studio.spec) ->
# installer (installer.iss). Requires Windows, Python 3.11+, `pip install ".[build]"`, and Inno Setup 6 (iscc).
# Optional: packaging/aegis.defaults.env with AEGIS_CLERK_PUBLISHABLE_KEY / AEGIS_CLERK_JWT_KEY so installed
# copies sign in with the workspace's GitHub sign-in out of the box. Never put model keys in that file.
$ErrorActionPreference = "Stop"
$root = Split-Path $PSScriptRoot -Parent
Set-Location $root

$py = if (Test-Path ".venv\Scripts\python.exe") { ".venv\Scripts\python.exe" } else { "python" }
$version = & $py -c "import aegis; print(aegis.__version__)"
if (-not $version) { throw "Could not read aegis.__version__" }

if (Test-Path "packaging\aegis.defaults.env") {
    $bad = Select-String -Path "packaging\aegis.defaults.env" -Pattern "^\s*AEGIS_LLM_" -Quiet
    if ($bad) { throw "packaging\aegis.defaults.env must not contain AEGIS_LLM_* settings (model keys are per user)." }
}

# 1. CLI exe (+ version_info.txt)
& "$PSScriptRoot\build_exe.ps1"
if ($LASTEXITCODE -ne 0) { throw "CLI build failed" }

# 2. Desktop app folder
Remove-Item -Recurse -Force build\pyinstaller-desktop, dist\desktop -ErrorAction SilentlyContinue
& $py -m PyInstaller --noconfirm --clean --distpath dist\desktop --workpath build\pyinstaller-desktop packaging\studio.spec
if ($LASTEXITCODE -ne 0) { throw "PyInstaller (desktop) failed" }
foreach ($required in @("AEGIS Studio.exe", "_internal\aegis\cli\studio\static\index.html", "_internal\aegis\cli\studio\static\login.html", "_internal\data\mock_registry.json")) {
    if (-not (Test-Path "dist\desktop\AEGIS Studio\$required")) { throw "Desktop build is missing $required" }
}
if (Get-ChildItem -Recurse "dist\desktop\AEGIS Studio" -Filter "*ground_truth*") { throw "Ground truth must never ship" }

# 3. Installer
$iscc = (Get-Command iscc -ErrorAction SilentlyContinue).Source
if (-not $iscc) { $iscc = "${env:ProgramFiles(x86)}\Inno Setup 6\ISCC.exe" }
if (-not (Test-Path $iscc)) { $iscc = Join-Path $env:LOCALAPPDATA "Programs\Inno Setup 6\ISCC.exe" }
if (-not (Test-Path $iscc)) { throw "Inno Setup 6 (ISCC.exe) not found" }
& $iscc "/DAppVersion=$version" packaging\installer.iss
if ($LASTEXITCODE -ne 0) { throw "Installer build failed" }

$setup = "dist\installer\AEGIS-Studio-Setup-$version.exe"
$hash = (Get-FileHash -Algorithm SHA256 $setup).Hash.ToLower()
"$hash  $(Split-Path $setup -Leaf)" | Set-Content -Encoding ascii "$setup.sha256"
Write-Host "Built $setup"
Write-Host "SHA-256 $hash"
Write-Host "Unsigned build: Windows SmartScreen will warn until the installer is code-signed."
