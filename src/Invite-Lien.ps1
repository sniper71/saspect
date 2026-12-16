# Execute DANS la sandbox : bloque le reseau local, filtre le DNS, puis ouvre le lien dans Edge.
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Windows.Forms
$chrono = [Diagnostics.Stopwatch]::StartNew()
function Show-Etape([string]$Texte) { Write-Host ('[{0,3:N0} s] {1}' -f $chrono.Elapsed.TotalSeconds, $Texte) }
function Show-Avis([string]$Texte, [string]$Boutons, [string]$Icone) {
    $defaut = if ($Boutons -eq 'YesNo') { 'Button2' } else { 'Button1' }
    return "$([System.Windows.Forms.MessageBox]::Show($Texte, 'Saspect', $Boutons, $Icone, $defaut))"
}

# Attend que le serveur DNS reponde. Un refus est definitif : inutile d'insister.
function Wait-Dns([string]$Serveur) {
    $options = @{ Name = 'quad9.net'; Type = 'A'; DnsOnly = $true; QuickTimeout = $true }
    if ($Serveur) { $options.Server = $Serveur }
    $limite = (Get-Date).AddSeconds(30)
    while ($true) {
        try { Resolve-DnsName @options | Out-Null; return }
        catch {
            if ($_.FullyQualifiedErrorId -match 'RCODE_REFUSED') { throw 'demande refusée par le réseau' }
            if ((Get-Date) -gt $limite) { throw 'aucune réponse' }
            Start-Sleep -Seconds 2
        }
    }
}

try { $Host.UI.RawUI.WindowTitle = 'Saspect : préparation, ne fermez pas' } catch { Write-Verbose 'Titre non modifiable.' }
Write-Host "Saspect prépare l'ouverture sécurisée du lien. Patientez, Edge s'ouvrira tout seul.`n"
$prive = '10.0.0.0/8','172.16.0.0/12','192.168.0.0/16','169.254.0.0/16','100.64.0.0/10'

# 1. Reseau local : protection obligatoire. Sans elle, le lien n'est jamais ouvert.
try {
    $mode = (Get-Content -LiteralPath 'C:\Session\dns.txt' -Raw).Trim()
    Show-Etape 'Blocage du réseau local...'
    New-NetFirewallRule -DisplayName 'Saspect TCP' -Direction Outbound -Action Block -Protocol TCP -RemoteAddress $prive | Out-Null
    # Restent ouverts : DHCP (67-68), et DNS (53) tant que le DNS a utiliser n'est pas choisi.
    New-NetFirewallRule -DisplayName 'Saspect UDP' -Direction Outbound -Action Block -Protocol UDP -RemoteAddress $prive -RemotePort '1-52','54-66','69-65535' | Out-Null
    if ((Get-Service mpssvc).Status -ne 'Running') { throw 'Pare-feu inactif' }
    if (Get-NetFirewallProfile -PolicyStore ActiveStore | Where-Object { "$($_.Enabled)" -ne 'True' }) { throw 'Profil de pare-feu inactif' }
} catch {
    [void](Show-Avis "Le réseau local n'a pas pu être bloqué. Par sécurité, le lien ne sera pas ouvert.`n`nDétail : $($_.Exception.Message)" 'OK' 'Error')
    exit 1
}

# 2. Filtrage DNS : protection supplementaire.
try {
    if ($mode -eq 'Entreprise') {
        Show-Etape "Connexion au DNS de l'entreprise..."
        Wait-Dns ''
    } else {
        Show-Etape 'Connexion au DNS filtrant Quad9...'
        $quad9 = '9.9.9.9', '149.112.112.112'
        Wait-Dns $quad9[0]
        Get-NetAdapter | Where-Object Status -eq 'Up' | Set-DnsClientServerAddress -ServerAddresses $quad9
        Clear-DnsClientCache
        New-NetFirewallRule -DisplayName 'Saspect DNS local' -Direction Outbound -Action Block -Protocol UDP -RemoteAddress $prive -RemotePort '53' | Out-Null
    }
} catch {
    $texte = "Le DNS ($mode) n'est pas disponible : $($_.Exception.Message).`n`nLe réseau local est bien bloqué, mais les sites dangereux connus ne seront pas filtrés par Saspect.`n`nOuvrir le lien quand même ?"
    if ((Show-Avis $texte 'YesNo' 'Warning') -ne 'Yes') { exit 1 }
}

# 3. Ouverture
try {
    $url = (Get-Content -LiteralPath 'C:\Session\lien.txt' -Raw).Trim()
    if ($url -notmatch '^https?://[^\s"]+$') { throw 'Lien invalide' }
    Show-Etape 'Ouverture du lien dans Edge...'
    Start-Process 'msedge.exe' -ArgumentList '--no-first-run', '--inprivate', ('"' + $url + '"')
    Start-Sleep -Seconds 5
} catch {
    [void](Show-Avis "Le lien n'a pas pu être ouvert.`n`nDétail : $($_.Exception.Message)" 'OK' 'Error')
}
