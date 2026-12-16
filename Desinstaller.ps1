#Requires -Version 5.1
#Requires -RunAsAdministrator
$ErrorActionPreference = 'Stop'
[Microsoft.Win32.Registry]::LocalMachine.DeleteSubKeyTree('SOFTWARE\Classes\*\shell\Saspect', $false)
foreach ($navigateur in 'Google\Chrome', 'Microsoft\Edge') {
    [Microsoft.Win32.Registry]::LocalMachine.DeleteSubKeyTree("SOFTWARE\$navigateur\NativeMessagingHosts\fr.saspect.hote", $false)
}
if ([Diagnostics.EventLog]::SourceExists('Saspect')) { Remove-EventLog -Source Saspect }
$menu = Join-Path ([Environment]::GetFolderPath('CommonPrograms')) 'Ouvrir un lien en securite.lnk'
if (Test-Path -LiteralPath $menu) { Remove-Item -LiteralPath $menu -Force }
$cible = Join-Path $env:ProgramFiles 'Saspect'
if (Test-Path -LiteralPath $cible) { Remove-Item -LiteralPath $cible -Recurse -Force }
Write-Host 'Outil supprime. Windows Sandbox reste active.'
Write-Host 'Le journal reste dans %LOCALAPPDATA%\Saspect.'
