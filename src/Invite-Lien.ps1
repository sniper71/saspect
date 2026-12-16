# Execute DANS la sandbox : bloque le reseau local, puis ouvre le lien dans Edge.
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Windows.Forms
$continuer = $true
$chrono = [Diagnostics.Stopwatch]::StartNew()
function Show-Etape([string]$Texte) { Write-Host ('[{0,3:N0} s] {1}' -f $chrono.Elapsed.TotalSeconds, $Texte) }
try { $Host.UI.RawUI.WindowTitle = 'Saspect : préparation, ne fermez pas' } catch { Write-Verbose 'Titre non modifiable.' }
Write-Host "Saspect prépare l'ouverture sécurisée du lien. Patientez, Edge s'ouvrira tout seul.`n"
try {
    Show-Etape 'Blocage du réseau local...'
    $prive = '10.0.0.0/8','172.16.0.0/12','192.168.0.0/16','169.254.0.0/16','100.64.0.0/10'
    New-NetFirewallRule -DisplayName 'Saspect TCP' -Direction Outbound -Action Block -Protocol TCP -RemoteAddress $prive | Out-Null
    Show-Etape 'Connexion au DNS filtrant Quad9...'
    # Quad9 bloque de nombreux domaines malveillants connus. S'il est injoignable, on demande.
    $quad9 = '9.9.9.9', '149.112.112.112'
    # Le reseau met parfois quelques secondes a arriver au demarrage de la sandbox.
    $limite = (Get-Date).AddSeconds(30)
    while ($true) {
        try { Resolve-DnsName -Name 'quad9.net' -Type A -Server $quad9[0] -DnsOnly -QuickTimeout | Out-Null; break }
        catch { if ((Get-Date) -gt $limite) { throw 'DNS Quad9 injoignable' }; Start-Sleep -Seconds 2 }
    }
    Get-NetAdapter | Where-Object Status -eq 'Up' | Set-DnsClientServerAddress -ServerAddresses $quad9
    Clear-DnsClientCache
    # Tout l'UDP local est bloque, DNS compris. Seul DHCP (67-68) reste ouvert.
    New-NetFirewallRule -DisplayName 'Saspect UDP' -Direction Outbound -Action Block -Protocol UDP -RemoteAddress $prive -RemotePort '1-66','69-65535' | Out-Null
    Show-Etape 'Vérification du pare-feu...'
    if ((Get-Service mpssvc).Status -ne 'Running') { throw 'Pare-feu inactif' }
    if (Get-NetFirewallProfile -PolicyStore ActiveStore | Where-Object { "$($_.Enabled)" -ne 'True' }) { throw 'Profil de pare-feu inactif' }
} catch {
    $r = [System.Windows.Forms.MessageBox]::Show("Une protection réseau (blocage du réseau local ou filtrage DNS) n'a pas pu être activée. Ouvrir le lien quand même ?`n`nDétail : $($_.Exception.Message)", 'Saspect', 'YesNo', 'Warning', 'Button2')
    $continuer = ("$r" -eq 'Yes')
}
if ($continuer) {
    try {
        $url = (Get-Content -LiteralPath 'C:\Session\lien.txt' -Raw).Trim()
        if ($url -notmatch '^https?://[^\s"]+$') { throw 'Lien invalide' }
        Show-Etape 'Ouverture du lien dans Edge...'
        Start-Process 'msedge.exe' -ArgumentList '--no-first-run', '--inprivate', ('"' + $url + '"')
        Start-Sleep -Seconds 5
    } catch {
        [void][System.Windows.Forms.MessageBox]::Show("Le lien n'a pas pu être ouvert.`n`nDétail : $($_.Exception.Message)", 'Saspect', 'OK', 'Error')
    }
}
