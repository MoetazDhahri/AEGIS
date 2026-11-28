# Builds dist/exe/aegis-<version>-windows-x64.exe (+ .sha256) and smoke-tests it. Spec: docs/DISTRIBUTION.md.
# Requires: Windows, Python 3.11+, `pip install ".[build]"` (PyInstaller). Run from anywhere.
$ErrorActionPreference = "Stop"
$root = Split-Path $PSScriptRoot -Parent
Set-Location $root

$py = if (Test-Path ".venv\Scripts\python.exe") { ".venv\Scripts\python.exe" } else { "python" }
$version = & $py -c "import aegis; print(aegis.__version__)"
if (-not $version) { throw "Could not read aegis.__version__" }
$parts = ($version -split "[.-]")[0..2] + @("0") | Select-Object -First 4
$tuple = ($parts | ForEach-Object { [int]($_ -replace "\D","0") }) -join ", "

# Windows file-version resource (shows in Explorer > Properties > Details)
@"
VSVersionInfo(
  ffi=FixedFileInfo(filevers=($tuple), prodvers=($tuple), mask=0x3f, flags=0x0, OS=0x40004, fileType=0x1, subtype=0x0, date=(0, 0)),
  kids=[
    StringFileInfo([StringTable('040904B0', [
      StringStruct('CompanyName', 'AEGIS Audit team'),
      StringStruct('FileDescription', 'AEGIS Audit - defensive auditor for tool-using AI agents'),
      StringStruct('FileVersion', '$version'),
      StringStruct('InternalName', 'aegis'),
      StringStruct('OriginalFilename', 'aegis.exe'),
      StringStruct('ProductName', 'AEGIS Audit'),
      StringStruct('ProductVersion', '$version')])]),
    VarFileInfo([VarStruct('Translation', [1033, 1200])])
  ]
)
"@ | Set-Content -Encoding utf8 packaging\version_info.txt

Remove-Item -Recurse -Force build\pyinstaller, dist\exe -ErrorAction SilentlyContinue
& $py -m PyInstaller --noconfirm --clean --distpath dist\exe_raw --workpath build\pyinstaller packaging\aegis.spec
if ($LASTEXITCODE -ne 0) { throw "PyInstaller failed" }

New-Item -ItemType Directory -Force dist\exe | Out-Null
$out = "dist\exe\aegis-$version-windows-x64.exe"
Move-Item -Force dist\exe_raw\aegis.exe $out
Remove-Item -Recurse -Force dist\exe_raw

# Smoke test: the exe must start on its own, print its version, and the doctor must pass without network.
$v = & $out version
if ($LASTEXITCODE -ne 0) { throw "Smoke test failed: aegis.exe version exited $LASTEXITCODE" }
Write-Host "smoke: $v"
& $out doctor | Out-Null
if ($LASTEXITCODE -ne 0) { throw "Smoke test failed: aegis.exe doctor exited $LASTEXITCODE" }

$hash = (Get-FileHash $out -Algorithm SHA256).Hash.ToLower()
"$hash  $(Split-Path $out -Leaf)" | Set-Content -Encoding ascii "$out.sha256"
Write-Host "built $out"
Write-Host "sha256 $hash"
