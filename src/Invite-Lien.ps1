# Execute DANS la sandbox : bloque le reseau local, puis ouvre le lien dans Edge.
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Windows.Forms
$continuer = $true
try {
    $prive = '10.0.0.0/8','172.16.0.0/12','192.168.0.0/16','169.254.0.0/16','100.64.0.0/10'
    New-NetFirewallRule -DisplayName 'Saspect TCP' -Direction Outbound -Action Block -Protocol TCP -RemoteAddress $prive | Out-Null
    # UDP 53 (DNS) et 67-68 (DHCP) restent ouverts, sinon Internet ne marche plus.
    New-NetFirewallRule -DisplayName 'Saspect UDP' -Direction Outbound -Action Block -Protocol UDP -RemoteAddress $prive -RemotePort '1-52','54-66','69-65535' | Out-Null
    if ((Get-Service mpssvc).Status -ne 'Running') { throw 'Pare-feu inactif' }
    if (Get-NetFirewallProfile -PolicyStore ActiveStore | Where-Object { "$($_.Enabled)" -ne 'True' }) { throw 'Profil de pare-feu inactif' }
} catch {
    $r = [System.Windows.Forms.MessageBox]::Show("Le réseau local n'a pas pu être bloqué. Ouvrir le lien quand même ?", 'Saspect', 'YesNo', 'Warning', 'Button2')
    $continuer = ("$r" -eq 'Yes')
}
if ($continuer) {
    $url = (Get-Content -LiteralPath 'C:\Session\lien.txt' -Raw).Trim()
    if ($url -match '^https?://[^\s"]+$') {
        Start-Process 'msedge.exe' -ArgumentList '--no-first-run', '--inprivate', ('"' + $url + '"')
    }
}
