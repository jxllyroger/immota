$ErrorActionPreference = "SilentlyContinue"
Set-Location $env:USERPROFILE
$Dest = "$env:LOCALAPPDATA\immota\bin"
$Tasks = @("immota-dns", "immota-wall", "immota-ui", "immota-fim", "immota-update")

foreach ($t in $Tasks) {
  schtasks /End /TN "Immota\$t" | Out-Null
  schtasks /Delete /TN "Immota\$t" /F | Out-Null
}
schtasks /Delete /TN "Immota" /F | Out-Null

foreach ($b in @("immota","immota-gate","immota-tray","immota-wall","immota-guard","immota-audit","immota-fim")) {
  Stop-Process -Name $b -Force
}

reg delete "HKCU\Software\Microsoft\Windows\CurrentVersion\Run" /v ImmotaTray /f | Out-Null
reg add "HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings" /v ProxyEnable /t REG_DWORD /d 0 /f | Out-Null

Get-NetAdapter | Where-Object { $_.Status -eq 'Up' } | ForEach-Object {
  $dns = (Get-DnsClientServerAddress -InterfaceIndex $_.ifIndex -AddressFamily IPv4).ServerAddresses
  if ($dns -contains "127.0.0.1") {
    netsh interface ip set dns $_.Name dhcp | Out-Null
  }
}
ipconfig /flushdns | Out-Null

Get-NetFirewallRule -DisplayName "ImmotaBan_*" | Remove-NetFirewallRule

$UserPath = [Environment]::GetEnvironmentVariable("Path", "User")
if ($UserPath -like "*$Dest*") {
  $CleanPath = ($UserPath -split ';' | Where-Object { $_ -and $_ -ne $Dest }) -join ';'
  [Environment]::SetEnvironmentVariable("Path", $CleanPath, "User")
}

Remove-Item -Recurse -Force "$env:LOCALAPPDATA\immota", "$env:APPDATA\immota", "$env:APPDATA\immota-gate"
Write-Host "[SYS] Immota completely uninstalled."
