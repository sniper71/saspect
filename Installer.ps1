#Requires -Version 5.1
#Requires -RunAsAdministrator
param(
    # Refuse l'installation si un script n'est pas signe par un editeur approuve.
    [switch]$ExigerSignature,
    [ValidatePattern('^[a-p]{32}$')][string]$IdExtension = 'omemhgohjppmgkffihibepmfgjcbdmob'
)
Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

$edition = (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion').EditionID
if ($edition -like 'Core*') { throw "Windows Famille ne propose pas Windows Sandbox." }
if (-not [Environment]::Is64BitProcess) { throw 'Lancez la version 64 bits de PowerShell.' }

# Program Files : un compte sans droits administrateur ne peut pas modifier l'outil.
$cible = Join-Path $env:ProgramFiles 'Saspect'
New-Item -ItemType Directory -Path $cible -Force | Out-Null
foreach ($nom in 'src\Saspect.ps1', 'src\Analyse.psm1', 'src\Invite-Lien.ps1', 'src\Hote-Navigateur.ps1', 'Desinstaller.ps1') {
    Copy-Item -LiteralPath (Join-Path $PSScriptRoot $nom) -Destination $cible -Force
    Unblock-File -LiteralPath (Join-Path $cible (Split-Path $nom -Leaf))
}

$politique = 'Bypass'
if ($ExigerSignature) {
    # Controle fait sur les copies installees, qu'un compte standard ne peut plus modifier.
    $approuves = @(Get-ChildItem Cert:\LocalMachine\TrustedPublisher | ForEach-Object Thumbprint)
    foreach ($script in Get-ChildItem -LiteralPath $cible -File | Where-Object { $_.Extension -in '.ps1', '.psm1' }) {
        $s = Get-AuthenticodeSignature -LiteralPath $script.FullName
        if ("$($s.Status)" -ne 'Valid' -or $approuves -notcontains $s.SignerCertificate.Thumbprint) {
            Remove-Item -LiteralPath $cible -Recurse -Force
            throw "Signature refusee : $($script.Name) ($($s.Status)). Saspect n'est pas installe."
        }
    }
    $politique = 'AllSigned'
    $gpo = "$(Get-ExecutionPolicy -Scope MachinePolicy)"
    if ($gpo -notin 'Undefined', 'AllSigned') {
        Write-Host "La GPO impose $gpo : elle l'emporte, et les signatures ne seront pas reverifiees a chaque lancement." -ForegroundColor Yellow
    }
}

$ps     = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
$outil  = Join-Path $cible 'Saspect.ps1'
$base   = "-NoProfile -ExecutionPolicy $politique -WindowStyle Hidden -File `"$outil`""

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
$raccourci.Hotkey       = 'CTRL+ALT+S'
$raccourci.IconLocation = "$env:SystemRoot\System32\imageres.dll,-78"
$raccourci.Save()

# Liaison avec l'extension Chrome et Edge : seul cet identifiant peut appeler Saspect.
$sansBom = New-Object Text.UTF8Encoding $false
$lanceur = Join-Path $cible 'Hote-Navigateur.cmd'
[IO.File]::WriteAllText($lanceur, "@echo off`r`n`"%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe`" -NoProfile -NonInteractive -ExecutionPolicy $politique -File `"%~dp0Hote-Navigateur.ps1`"`r`n", $sansBom)
$manifeste = Join-Path $cible 'fr.saspect.hote.json'
$json = ConvertTo-Json -InputObject ([ordered]@{
    name = 'fr.saspect.hote'; description = 'Saspect'; path = $lanceur; type = 'stdio'
    allowed_origins = @("chrome-extension://$IdExtension/")
})
[IO.File]::WriteAllText($manifeste, $json, $sansBom)
foreach ($navigateur in 'Google\Chrome', 'Microsoft\Edge') {
    $k = [Microsoft.Win32.Registry]::LocalMachine.CreateSubKey("SOFTWARE\$navigateur\NativeMessagingHosts\fr.saspect.hote")
    $k.SetValue('', $manifeste); $k.Close()
}
$copieExtension = Join-Path $cible 'extension'
New-Item -ItemType Directory -Path $copieExtension -Force | Out-Null
Copy-Item -Path (Join-Path $PSScriptRoot 'extension\*') -Destination $copieExtension -Force

if (-not [Diagnostics.EventLog]::SourceExists('Saspect')) { New-EventLog -LogName Application -Source Saspect }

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
