$ErrorActionPreference = "SilentlyContinue"
Set-Location $env:USERPROFILE
$Dest = "$env:LOCALAPPDATA\immota\bin"
if (Test-Path "$Dest\immota.exe") { & "$Dest\immota.exe" uninstall }
$UserPath = [Environment]::GetEnvironmentVariable("Path", "User")
if ($UserPath -like "*$Dest*") {
  $Clean = ($UserPath -split ';' | Where-Object { $_ -and $_ -ne $Dest }) -join ';'
  [Environment]::SetEnvironmentVariable("Path", $Clean, "User")
}
Remove-Item -Recurse -Force "$env:LOCALAPPDATA\immota", "$env:APPDATA\immota"
Write-Host "[SYS] Immota completely uninstalled."
