$ErrorActionPreference = "Stop"
$Base = "https://github.com/jxllyroger/immota"
$Res = Invoke-WebRequest -Uri "$Base/releases/latest" -MaximumRedirection 5 -UseBasicParsing
$Tag = ($Res.BaseResponse.ResponseUri.AbsoluteUri -split '/tag/')[-1]

$Dest = "$env:LOCALAPPDATA\immota\bin"
New-Item -ItemType Directory -Force -Path $Dest | Out-Null
Invoke-RestMethod -Uri "$Base/releases/download/$Tag/immota-windows-x86_64.exe" -OutFile "$Dest\immota.exe"

$UserPath = [Environment]::GetEnvironmentVariable("Path", "User")
if ($UserPath -notlike "*$Dest*") {
    [Environment]::SetEnvironmentVariable("Path", "$UserPath;$Dest", "User")
    $env:Path += ";$Dest"
}
& "$Dest\immota.exe" setup
Write-Host "[SYS] Installed Immota $Tag"
