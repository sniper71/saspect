#Requires -Version 5.1
#Requires -RunAsAdministrator
Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

$edition = (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion').EditionID
if ($edition -like 'Core*') { throw "Windows Famille ne propose pas Windows Sandbox." }
if (-not [Environment]::Is64BitProcess) { throw 'Lancez la version 64 bits de PowerShell.' }

# Program Files : un compte sans droits administrateur ne peut pas modifier l'outil.
$cible = Join-Path $env:ProgramFiles 'Saspect'
New-Item -ItemType Directory -Path $cible -Force | Out-Null
foreach ($nom in 'src\Saspect.ps1', 'src\Analyse.psm1', 'src\Invite-Lien.ps1', 'Desinstaller.ps1') {
    Copy-Item -LiteralPath (Join-Path $PSScriptRoot $nom) -Destination $cible -Force
    Unblock-File -LiteralPath (Join-Path $cible (Split-Path $nom -Leaf))
}

$ps     = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
$outil  = Join-Path $cible 'Saspect.ps1'
$base   = "-NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File `"$outil`""

# API .NET : avec le fournisseur PowerShell, le * de la cle serait pris pour un joker.
$cle = [Microsoft.Win32.Registry]::LocalMachine.CreateSubKey('SOFTWARE\Classes\*\shell\Saspect')
$cle.SetValue('', 'Ouvrir avec Saspect')
$cle.SetValue('Icon', "$env:SystemRoot\System32\imageres.dll,-78")
$cle.SetValue('MultiSelectModel', 'Single')
$cmd = $cle.CreateSubKey('command')
$cmd.SetValue('', "`"$ps`" $base -Fichier `"%1`"")
$cmd.Close(); $cle.Close()

$menu = Join-Path ([Environment]::GetFolderPath('CommonPrograms')) 'Ouvrir un lien en securite.lnk'
$raccourci = (New-Object -ComObject WScript.Shell).CreateShortcut($menu)
$raccourci.TargetPath  = $ps
$raccourci.Arguments   = "$base -Lien"
$raccourci.WindowStyle = 7
$raccourci.IconLocation = "$env:SystemRoot\System32\imageres.dll,-78"
$raccourci.Save()

# Retire l'ancienne version 0.1, qui s'appelait SasSecurise.
[Microsoft.Win32.Registry]::LocalMachine.DeleteSubKeyTree('SOFTWARE\Classes\*\shell\SasSecurise', $false)
$ancien = Join-Path $env:ProgramFiles 'SasSecurise'
if (Test-Path -LiteralPath $ancien) { Remove-Item -LiteralPath $ancien -Recurse -Force }

Write-Host 'Activation de Windows Sandbox...'
$fonction = Get-WindowsOptionalFeature -Online -FeatureName 'Containers-DisposableClientVM'
if ("$($fonction.State)" -ne 'Enabled') {
    $r = Enable-WindowsOptionalFeature -Online -FeatureName 'Containers-DisposableClientVM' -All -NoRestart
    if ($r.RestartNeeded) { Write-Host 'REDEMARREZ le PC avant la premiere utilisation.' -ForegroundColor Yellow }
}
Write-Host 'Installation terminee.' -ForegroundColor Green
Write-Host 'Apres le redemarrage eventuel, lancez l''autotest (voir LISEZMOI.txt).'
