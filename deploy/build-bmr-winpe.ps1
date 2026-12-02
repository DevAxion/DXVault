<#
.SYNOPSIS
  Builds a bootable Windows PE Bare-Metal Recovery (BMR) ISO embedding dxvault-agent.exe.
.DESCRIPTION
  Requires Windows ADK + WinPE Add-on installed on build machine.
#>
param(
    [string]$WorkDir = "C:\WinPE_DXVault",
    [string]$OutIso = "C:\WinPE_DXVault\DXVault-WinPE-BMR.iso"
)

$ErrorActionPreference = "Stop"
$repoRoot = Split-Path -Parent $PSScriptRoot
$agentExe = Join-Path $repoRoot "proxy\bin\dxvault-agent.exe"
if (-not (Test-Path $agentExe)) { throw "dxvault-agent.exe tapılmadı: $agentExe" }

$adkRoot = "${env:ProgramFiles(x86)}\Windows Kits\10\Assessment and Deployment Kit"
$copype = Join-Path $adkRoot "Windows Preinstallation Environment\copype.cmd"
$makeWinPE = Join-Path $adkRoot "Windows Preinstallation Environment\MakeWinPEMedia.cmd"
if (-not (Test-Path $copype)) {
    throw "Windows ADK WinPE Add-on tapılmadı ($adkRoot). Quraşdırıldıqdan sonra yenidən işlədin."
}

if (Test-Path $WorkDir) { Remove-Item $WorkDir -Recurse -Force }
& cmd.exe /c "`"$copype`" amd64 `"$WorkDir`"" | Out-Host

$mountDir = Join-Path $WorkDir "mount"
$wimPath = Join-Path $WorkDir "media\sources\boot.wim"
Dism /Mount-Image /ImageFile:"$wimPath" /Index:1 /MountDir:"$mountDir" | Out-Host
try {
    $dstDir = Join-Path $mountDir "DXVault"
    New-Item -ItemType Directory -Path $dstDir -Force | Out-Null
    Copy-Item $agentExe (Join-Path $dstDir "dxvault-agent.exe") -Force
    $startnet = Join-Path $mountDir "Windows\System32\startnet.cmd"
    Add-Content -Path $startnet -Value "`r`necho DXVault WinPE BMR: C:\DXVault\dxvault-agent.exe restore-raw --help"
}
finally {
    Dism /Unmount-Image /MountDir:"$mountDir" /Commit | Out-Host
}

& cmd.exe /c "`"$makeWinPE`" /ISO `"$WorkDir`" `"$OutIso`"" | Out-Host
Write-Host "[OK] Bootable WinPE BMR ISO hazırdır: $OutIso" -ForegroundColor Green
