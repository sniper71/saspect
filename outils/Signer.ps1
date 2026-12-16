#Requires -Version 5.1
<#
  Cree une copie signee de Saspect et le fichier des empreintes SHA-256.
  outils\Signer.ps1 -Empreinte <empreinte du certificat> -Destination C:\SaspectSigne
#>
param(
    [Parameter(Mandatory)][ValidatePattern('^[0-9A-Fa-f]{40}$')][string]$Empreinte,
    [Parameter(Mandatory)][string]$Destination,
    [string]$Horodatage = 'http://timestamp.digicert.com'
)
Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'
if (Test-Path -LiteralPath $Destination) { throw 'Le dossier de destination existe deja.' }
$cert = Get-ChildItem Cert:\CurrentUser\My, Cert:\LocalMachine\My -CodeSigningCert |
    Where-Object Thumbprint -eq $Empreinte | Select-Object -First 1
if (-not $cert) { throw 'Certificat de signature introuvable.' }

$racine = Split-Path $PSScriptRoot -Parent
New-Item -ItemType Directory -Path $Destination | Out-Null
$Destination = (Get-Item -LiteralPath $Destination).FullName
foreach ($nom in 'Installer.ps1', 'Desinstaller.ps1', 'LISEZMOI.txt', 'src', 'extension', 'gpo') {
    Copy-Item -LiteralPath (Join-Path $racine $nom) -Destination $Destination -Recurse
}
Get-ChildItem -LiteralPath $Destination -Recurse -File | Where-Object { $_.Extension -in '.ps1', '.psm1' } | ForEach-Object {
    $s = Set-AuthenticodeSignature -FilePath $_.FullName -Certificate $cert -HashAlgorithm SHA256 -TimestampServer $Horodatage
    if ("$($s.Status)" -ne 'Valid') { throw "Signature invalide : $($_.Name) - $($s.StatusMessage)" }
}
$lignes = Get-ChildItem -LiteralPath $Destination -Recurse -File | ForEach-Object {
    "$((Get-FileHash -LiteralPath $_.FullName -Algorithm SHA256).Hash.ToLower())  $($_.FullName.Substring($Destination.Length + 1).Replace('\', '/'))"
}
[IO.File]::WriteAllLines((Join-Path $Destination 'SHA256SUMS'), [string[]]$lignes)
Write-Host "Copie signee : $Destination" -ForegroundColor Green
