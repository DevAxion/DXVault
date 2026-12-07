<#
.SYNOPSIS
  DXVault Windows Auto-Installer (Server, Local Proxy, Remote Proxy, In-Guest Agent + optional HTTPS).
.EXAMPLE
  .\install-windows.ps1 -Role Server -Https
  .\install-windows.ps1 -Role Agent -Token "MyStrongToken123"
#>
param(
    [ValidateSet("Server", "Proxy", "Agent", "All")]
    [string]$Role = "Server",
    [string]$InstallDir = "C:\Program Files\DXVault",
    [int]$ServerPort = 5050,
    [int]$HttpsPort = 5443,
    [int]$ProxyPort = 8443,
    [int]$AgentPort = 8444,
    [switch]$Https,
    [string]$Token = ""
)

$ErrorActionPreference = "Stop"

$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw "Zəhmət olmasa bu skripti Administrator olaraq çalışdırın."
}

$repoRoot = Split-Path -Parent $PSScriptRoot
New-Item -ItemType Directory -Path $InstallDir -Force | Out-Null

if ([string]::IsNullOrWhiteSpace($Token) -and ($Role -in @("Proxy", "Agent", "All"))) {
    $bytes = New-Object byte[] 18
    [Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($bytes)
    $Token = [Convert]::ToBase64String($bytes).Replace("+", "").Replace("/", "").Replace("=", "")
    Write-Host "Yaradılmış Bearer Token: $Token" -ForegroundColor Yellow
}

function Register-SystemBootTask($TaskName, $ExePath, $Arguments, $WorkDir, $Description) {
    $action = New-ScheduledTaskAction -Execute $ExePath -Argument $Arguments -WorkingDirectory $WorkDir
    $trigger = New-ScheduledTaskTrigger -AtStartup
    $settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -RestartCount 3 -RestartInterval (New-TimeSpan -Minutes 1) -ExecutionTimeLimit (New-TimeSpan -Days 0)
    $sysPrincipal = New-ScheduledTaskPrincipal -UserId "SYSTEM" -LogonType ServiceAccount -RunLevel Highest
    Register-ScheduledTask -TaskName $TaskName -Action $action -Trigger $trigger -Settings $settings -Principal $sysPrincipal -Description $Description -Force | Out-Null
    Start-ScheduledTask -TaskName $TaskName
    Write-Host "[OK] Windows background task quraşdırıldı və başladıldı: $TaskName" -ForegroundColor Green
}

if ($Role -in @("Server", "All")) {
    $srvDest = Join-Path $InstallDir "server"
    $proxyDest = Join-Path $InstallDir "proxy"
    New-Item -ItemType Directory -Path $srvDest, $proxyDest -Force | Out-Null

    Write-Host "DXVault Server publish edilir -> $srvDest ..." -ForegroundColor Cyan
    dotnet publish (Join-Path $repoRoot "server\DXVault.Server.csproj") -c Release -o $srvDest | Out-Host
    Copy-Item (Join-Path $repoRoot "proxy\bin\dxvault-proxy.exe") (Join-Path $proxyDest "dxvault-proxy.exe") -Force
    $agentDest = Join-Path $InstallDir "agent"
    New-Item -ItemType Directory -Path $agentDest -Force | Out-Null
    foreach ($ab in @("dxvault-agent.exe", "dxvault-agent-linux")) {
        $srcAb = Join-Path $repoRoot "proxy\bin\$ab"
        if (Test-Path $srcAb) { Copy-Item $srcAb (Join-Path $agentDest $ab) -Force }
    }

    $pfxArgs = ""
    $openPort = $ServerPort
    $urlScheme = "http"
    if ($Https) {
        $certDir = Join-Path $srvDest "certs"
        New-Item -ItemType Directory -Path $certDir -Force | Out-Null
        $pfxPath = Join-Path $certDir "dxvault.pfx"
        $pfxPwd = ConvertTo-SecureString -String "DXVaultTLS!2026" -Force -AsPlainText
        $cert = New-SelfSignedCertificate -DnsName $env:COMPUTERNAME, "localhost", "127.0.0.1" -CertStoreLocation "Cert:\LocalMachine\My" -NotAfter (Get-Date).AddYears(5)
        Export-PfxCertificate -Cert $cert -FilePath $pfxPath -Password $pfxPwd | Out-Null
        $pfxArgs = " --DXVault:TlsPfxPath=`"$pfxPath`" --DXVault:TlsPfxPassword=`"DXVaultTLS!2026`" --DXVault:HttpsPort=$HttpsPort"
        $openPort = $HttpsPort
        $urlScheme = "https"
        Write-Host "[OK] Self-signed HTTPS PFX yaradıldı: $pfxPath (Port $HttpsPort)" -ForegroundColor Green
    }

    $srvArgs = "--urls `"http://0.0.0.0:$ServerPort`" --DXVault:ProxyBinaryPath=`"$proxyDest\dxvault-proxy.exe`"$pfxArgs"
    New-NetFirewallRule -DisplayName "DXVault Web Console ($openPort)" -Direction Inbound -Protocol TCP -LocalPort $openPort -Action Allow -ErrorAction SilentlyContinue | Out-Null
    New-NetFirewallRule -DisplayName "DXVault vPower NFS TCP (111,2049,20048)" -Direction Inbound -Protocol TCP -LocalPort @(111, 2049, 20048) -Action Allow -ErrorAction SilentlyContinue | Out-Null
    New-NetFirewallRule -DisplayName "DXVault vPower NFS UDP (111,20048)" -Direction Inbound -Protocol UDP -LocalPort @(111, 20048) -Action Allow -ErrorAction SilentlyContinue | Out-Null
    Register-SystemBootTask "DXVault-Server" (Join-Path $srvDest "DXVault.Server.exe") $srvArgs $srvDest "DXVault Backup Control Plane Server"
    Write-Host "Konsol ünvanı: ${urlScheme}://$($env:COMPUTERNAME):$openPort" -ForegroundColor Cyan
}

if ($Role -in @("Proxy", "All")) {
    $proxyDest = Join-Path $InstallDir "proxy"
    New-Item -ItemType Directory -Path $proxyDest -Force | Out-Null
    $proxyExe = Join-Path $proxyDest "dxvault-proxy.exe"
    Copy-Item (Join-Path $repoRoot "proxy\bin\dxvault-proxy.exe") $proxyExe -Force
    New-NetFirewallRule -DisplayName "DXVault Remote Proxy ($ProxyPort)" -Direction Inbound -Protocol TCP -LocalPort $ProxyPort -Action Allow -ErrorAction SilentlyContinue | Out-Null
    & $proxyExe install-service --listen "0.0.0.0:$ProxyPort" --token "$Token" --service-name "DXVaultProxy" | Out-Host
    Write-Host "[OK] Native Windows Service quraşdırıldı və başladıldı: DXVaultProxy" -ForegroundColor Green
}

if ($Role -in @("Agent", "All")) {
    $agentDest = Join-Path $InstallDir "agent"
    New-Item -ItemType Directory -Path $agentDest -Force | Out-Null
    $agentExe = Join-Path $agentDest "dxvault-agent.exe"
    Copy-Item (Join-Path $repoRoot "proxy\bin\dxvault-agent.exe") $agentExe -Force
    New-NetFirewallRule -DisplayName "DXVault In-Guest Agent ($AgentPort)" -Direction Inbound -Protocol TCP -LocalPort $AgentPort -Action Allow -ErrorAction SilentlyContinue | Out-Null
    & $agentExe install-service --listen "0.0.0.0:$AgentPort" --token "$Token" --service-name "DXVaultAgent" | Out-Host
    Write-Host "[OK] Native Windows Service quraşdırıldı və başladıldı: DXVaultAgent (services.msc-də görünür)" -ForegroundColor Green
}
