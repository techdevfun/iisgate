/**
 * The PowerShell collector printed by `iisgate collect-script`.
 * Read-only: registry reads, file version reads, Get-HotFix, and an
 * optional IIS app-pool listing. It writes nothing on the host; it
 * prints one JSON object matching the evidence schema in the README.
 */
export const COLLECT_SCRIPT = `# iisgate host evidence collector (read-only)
# Run on the Windows host, review the output, save it as evidence JSON,
# then judge it offline with: iisgate scan <folder-with-evidence>
$ErrorActionPreference = "SilentlyContinue"

$os = Get-CimInstance Win32_OperatingSystem
$release = (Get-ItemProperty "HKLM:\\SOFTWARE\\Microsoft\\NET Framework Setup\\NDP\\v4\\Full").Release
$net35 = (Get-ItemProperty "HKLM:\\SOFTWARE\\Microsoft\\NET Framework Setup\\NDP\\v3.5").Install

function Get-FileBuild($path) {
  if (Test-Path $path) {
    return (Get-Item $path).VersionInfo.FileVersion
  }
  return $null
}

$systemWeb4 = Get-FileBuild "$env:WINDIR\\Microsoft.NET\\Framework64\\v4.0.30319\\System.Web.dll"
$systemWeb2 = Get-FileBuild "$env:WINDIR\\Microsoft.NET\\Framework64\\v2.0.50727\\System.Web.dll"

$kbs = @(Get-HotFix | ForEach-Object { $_.HotFixID })

$pendingReboot = (Test-Path "HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Component Based Servicing\\RebootPending") -or
  (Test-Path "HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\WindowsUpdate\\Auto Update\\RebootRequired")

$pools = @()
if (Get-Module -ListAvailable WebAdministration) {
  Import-Module WebAdministration
  $pools = @(Get-ChildItem IIS:\\AppPools | ForEach-Object {
    @{ name = $_.Name; managedRuntimeVersion = $_.managedRuntimeVersion }
  })
}

$evidence = [ordered]@{
  iisgateEvidence = 1
  hostname = $env:COMPUTERNAME
  osCaption = $os.Caption
  osBuild = $os.BuildNumber
  collectedAt = (Get-Date).ToUniversalTime().ToString("o")
  frameworkReleaseDword = $release
  dotNet35Installed = ($net35 -eq 1)
  systemWebFileBuild = $systemWeb4
  systemWeb35FileBuild = $systemWeb2
  installedKBs = $kbs
  pendingReboot = [bool]$pendingReboot
  appPools = $pools
}

$evidence | ConvertTo-Json -Depth 4
`;
