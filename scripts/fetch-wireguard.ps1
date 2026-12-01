# Descarga el MSI oficial de WireGuard para Windows y verifica su firma Authenticode
# antes de dejarlo en app/src-tauri/resources/ para que el instalador lo incluya.
param([string]$Version = "0.5.3")
# SHA-256 conocido de cada versión aceptada (además de la firma).
$Known = @{ "0.5.3" = "76FCEC042C5989C5B816CD32EAED1E5B1C3B998A4B1C9ECA55F299E3314EF7E4" }
$ErrorActionPreference = "Stop"
$dest = Join-Path $PSScriptRoot "..\app\src-tauri\resources\wireguard-amd64.msi"
New-Item -ItemType Directory -Force -Path (Split-Path $dest) | Out-Null
$url = "https://download.wireguard.com/windows-client/wireguard-amd64-$Version.msi"
Invoke-WebRequest -Uri $url -OutFile $dest -UseBasicParsing
$sig = Get-AuthenticodeSignature $dest
if ($sig.Status -ne "Valid" -or $sig.SignerCertificate.Subject -notmatch "O=WireGuard LLC") {
  Remove-Item $dest
  throw "Firma inválida en el MSI de WireGuard: $($sig.Status) / $($sig.SignerCertificate.Subject)"
}
if ($Known.ContainsKey($Version) -and (Get-FileHash $dest -Algorithm SHA256).Hash -ne $Known[$Version]) {
  Remove-Item $dest
  throw "El SHA-256 del MSI de WireGuard $Version no coincide con el conocido."
}
Write-Host "WireGuard $Version verificado: $($sig.SignerCertificate.Subject)"
