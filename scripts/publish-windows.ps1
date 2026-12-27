# Native Windows PowerShell publish script for LocomoKeyLocker.Desktop + lkl-mcp.exe
param(
    [switch]$SelfContained,
    [string]$PrivateKeyPath = ""
)

$ErrorActionPreference = "Stop"
$RepoRoot = Split-Path -Parent $PSScriptRoot
$OutDir = Join-Path $RepoRoot "dist\win-x64"
$ScFlag = if ($SelfContained) { "true" } else { "false" }

if (Get-Command python -ErrorAction SilentlyContinue) {
    $signArgs = @((Join-Path $PSScriptRoot "sign-ui-manifest.py"))
    if ($PrivateKeyPath) {
        $signArgs += @("--private-key", $PrivateKeyPath)
    }
    & python @signArgs
} else {
    Write-Host "[WARN] Python not found; skipping manifest re-hash/sign step."
}

Write-Host "[publish-windows] Publishing Desktop + lkl-mcp.exe (self-contained=$ScFlag)..."
& dotnet publish (Join-Path $RepoRoot "src\LocomoKeyLocker.Desktop\LocomoKeyLocker.Desktop.csproj") `
    -c Release -r win-x64 --self-contained $ScFlag -o $OutDir
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

& dotnet publish (Join-Path $RepoRoot "src\LklMcpShim\LklMcpShim.csproj") `
    -c Release -r win-x64 --self-contained $ScFlag -o $OutDir
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

Write-Host "[publish-windows] Done: $OutDir"
