$ErrorActionPreference = "Stop"
$Base = "https://github.com/jxllyroger/immota"
$Tag = (Invoke-RestMethod -Uri "https://api.github.com/repos/jxllyroger/immota/releases/latest").tag_name

$Dest = "$env:LOCALAPPDATA\immota\bin"
New-Item -ItemType Directory -Force -Path $Dest | Out-Null
Invoke-RestMethod -Uri "$Base/releases/download/$Tag/immota-windows-x86_64.exe" -OutFile "$Dest\immota.new.exe"

# Stop a running copy only after the download, while DNS still works.
cmd /c "schtasks /End /TN Immota\immota >nul 2>&1"
Get-Process immota -ErrorAction SilentlyContinue | Stop-Process -Force
Start-Sleep -Seconds 1
Move-Item -Force "$Dest\immota.new.exe" "$Dest\immota.exe"

$UserPath = [Environment]::GetEnvironmentVariable("Path", "User")
if ($UserPath -notlike "*$Dest*") {
    [Environment]::SetEnvironmentVariable("Path", "$UserPath;$Dest", "User")
    $env:Path += ";$Dest"
}
& "$Dest\immota.exe" setup
Write-Host "[SYS] Installed Immota $Tag"
