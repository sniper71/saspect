#Requires -Version 5.1
#Requires -RunAsAdministrator
$ErrorActionPreference = 'Stop'
[Microsoft.Win32.Registry]::LocalMachine.DeleteSubKeyTree('SOFTWARE\Classes\*\shell\SasSecurise', $false)
$menu = Join-Path ([Environment]::GetFolderPath('CommonPrograms')) 'Ouvrir un lien en securite.lnk'
if (Test-Path -LiteralPath $menu) { Remove-Item -LiteralPath $menu -Force }
$cible = Join-Path $env:ProgramFiles 'SasSecurise'
if (Test-Path -LiteralPath $cible) { Remove-Item -LiteralPath $cible -Recurse -Force }
Write-Host 'Outil supprime. Windows Sandbox reste active.'
Write-Host 'Le journal reste dans %LOCALAPPDATA%\SasSecurise.'
