$ErrorActionPreference = "SilentlyContinue"
$Dest = "$env:LOCALAPPDATA\immota\bin"
$Tasks = @("immota-dns", "immota-wall", "immota-ui", "immota-fim", "immota-update")

# 1. End and delete Scheduled Tasks
foreach ($t in $Tasks) {
  schtasks /End /TN "Immota\$t" | Out-Null
  schtasks /Delete /TN "Immota\$t" /F | Out-Null
}
schtasks /Delete /TN "Immota" /F | Out-Null

# 2. Stop running processes
foreach ($b in @("immota","immota-gate","immota-tray","immota-wall","immota-guard","immota-audit","immota-fim")) {
  Stop-Process -Name $b -Force
}

# 3. Remove tray autostart & reset WinINET proxy if set
reg delete "HKCU\Software\Microsoft\Windows\CurrentVersion\Run" /v ImmotaTray /f | Out-Null
reg add "HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings" /v ProxyEnable /t REG_DWORD /d 0 /f | Out-Null

# 4. Restore DHCP DNS on adapters pointing to 127.0.0.1
Get-NetAdapter | Where-Object { $_.Status -eq 'Up' } | ForEach-Object {
  $dns = (Get-DnsClientServerAddress -InterfaceIndex $_.ifIndex -AddressFamily IPv4).ServerAddresses
  if ($dns -contains "127.0.0.1") {
    netsh interface ip set dns $_.Name dhcp | Out-Null
  }
}
ipconfig /flushdns | Out-Null

# 5. Remove any ImmotaBan_* firewall rules
Get-NetFirewallRule -DisplayName "ImmotaBan_*" | Remove-NetFirewallRule

# 6. Remove bin directory from User PATH
$UserPath = [Environment]::GetEnvironmentVariable("Path", "User")
if ($UserPath -like "*$Dest*") {
  $CleanPath = ($UserPath -split ';' | Where-Object { $_ -and $_ -ne $Dest }) -join ';'
  [Environment]::SetEnvironmentVariable("Path", $CleanPath, "User")
}

# 7. Remove binaries and state directories
Remove-Item -Recurse -Force "$env:LOCALAPPDATA\immota", "$env:APPDATA\immota", "$env:APPDATA\immota-gate"
Write-Host "[SYS] Immota completely uninstalled."