$ErrorActionPreference = "Stop"
$Repo = "jxllyroger/immota"
$HostUrl = "https://github.com"
$BaseUrl = "$HostUrl/$Repo"

$LatestResponse = Invoke-WebRequest -Uri "$BaseUrl/releases/latest" -MaximumRedirection 5 -UseBasicParsing
$Tag = ($LatestResponse.BaseResponse.ResponseUri.AbsoluteUri -split '/tag/')[-1]
if ([string]::IsNullOrWhiteSpace($Tag) -or $Tag -like "*releases*") {
    throw "[ERR] Could not resolve latest release tag for $Repo."
}

$Dest = "$env:LOCALAPPDATA\immota\bin"
New-Item -ItemType Directory -Force -Path $Dest | Out-Null

$Bins = @("immota","immota-gate","immota-tray","immota-wall","immota-guard","immota-audit","immota-fim")
foreach ($b in $Bins) {
    Write-Host "[DL ] $b ($Tag)..."
    Invoke-RestMethod -Uri "$BaseUrl/releases/download/$Tag/$b-windows-x86_64.exe" -OutFile "$Dest\$b.exe"
}
$UserPath = [Environment]::GetEnvironmentVariable("Path", "User")
if ($UserPath -notlike "*$Dest*") {
    [Environment]::SetEnvironmentVariable("Path", "$UserPath;$Dest", "User")
    $env:Path += ";$Dest"
}
& "$Dest\immota.exe" setup
Write-Host "[SYS] Installed and configured Immota $Tag"
