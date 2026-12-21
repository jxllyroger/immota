$ErrorActionPreference = "Stop"
$Repo = "jxllyroger/immota"
$Tag = gh release view -R $Repo --json tagName -q .tagName
$Dest = "$env:LOCALAPPDATA\immota\bin"
New-Item -ItemType Directory -Force -Path $Dest | Out-Null

$Bins = @("immota","immota-gate","immota-tray","immota-wall","immota-guard","immota-audit","immota-fim")
foreach ($b in $Bins) {
  gh release download $Tag -R $Repo -p "$b-windows-x86_64.exe" -O "$Dest\$b.exe" --clobber
}
$UserPath = [Environment]::GetEnvironmentVariable("Path", "User")
if ($UserPath -notlike "*$Dest*") {
  [Environment]::SetEnvironmentVariable("Path", "$UserPath;$Dest", "User")
  $env:Path += ";$Dest"
}
& "$Dest\immota.exe" setup
Write-Host "[SYS] Installed and configured Immota $Tag"
