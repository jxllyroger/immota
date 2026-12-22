$ErrorActionPreference = "SilentlyContinue"
Set-Location $env:USERPROFILE
$Dest = "$env:LOCALAPPDATA\immota\bin"
if (Test-Path "$Dest\immota.exe") { & "$Dest\immota.exe" uninstall }
Get-Process immota | Stop-Process -Force
Start-Sleep -Seconds 1
$UserPath = [Environment]::GetEnvironmentVariable("Path", "User")
if ($UserPath -like "*$Dest*") {
  $Clean = ($UserPath -split ';' | Where-Object { $_ -and $_ -ne $Dest }) -join ';'
  [Environment]::SetEnvironmentVariable("Path", $Clean, "User")
}
Remove-Item -Recurse -Force "$env:LOCALAPPDATA\immota", "$env:APPDATA\immota"
if (Test-Path "$Dest\immota.exe") {
  Write-Host "[ERR] Could not remove $Dest\immota.exe. Run this again as Administrator."
  exit 1
}
Write-Host "[SYS] Immota completely uninstalled."
