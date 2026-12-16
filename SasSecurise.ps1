#Requires -Version 5.1
<#
  SasSecurise : ouvre une piece jointe ou un lien dans Windows Sandbox.
  Principe : en cas d'erreur ou de doute technique, rien n'est ouvert sur le PC.

  SasSecurise.ps1 -Fichier "C:\chemin\fichier.pdf"
  SasSecurise.ps1 -Lien
  SasSecurise.ps1 -Test      (autotest, n'ouvre pas la sandbox)
#>
param(
    [string]$Fichier,
    [switch]$Lien,
    [switch]$Test
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Windows.Forms
Add-Type -AssemblyName Microsoft.VisualBasic
Add-Type -AssemblyName System.IO.Compression
Add-Type -AssemblyName System.IO.Compression.FileSystem

$Titre       = 'Sas sécurisé'
$Racine      = Join-Path $env:LOCALAPPDATA 'SasSecurise'
$Sessions    = Join-Path $Racine 'sessions'
$Journal     = Join-Path $Racine 'journal.csv'
$TailleMax   = 1GB
$DossierSas  = 'C:\Session'
$Executables = 'exe','com','scr','pif','msi','bat','cmd','ps1','vbs','vbe','js','jse','wsf','hta','lnk','jar','reg','dll','cpl','msc','iso','img','vhd','vhdx','url','chm'
$Office      = 'doc','docx','docm','dot','dotm','xls','xlsx','xlsm','xlsb','xlam','ppt','pptx','pptm','rtf','odt','ods','odp','one'
$Raccourcisseurs = 'bit.ly','tinyurl.com','t.co','is.gd','cutt.ly','goo.gl','ow.ly','rebrand.ly','shorturl.at'

# ---------- Interface ----------
function Show-Message([string]$Texte, [string]$Icone = 'Information', [string]$Boutons = 'OK') {
    $proprietaire = New-Object System.Windows.Forms.Form
    $proprietaire.TopMost = $true
    try {
        # Le deuxieme bouton (Non) est choisi par defaut.
        $defaut = if ($Boutons -eq 'YesNo') { 'Button2' } else { 'Button1' }
        return [System.Windows.Forms.MessageBox]::Show($proprietaire, $Texte, $Titre, $Boutons, $Icone, $defaut).ToString()
    } finally { $proprietaire.Dispose() }
}

function Write-Journal([string]$Type, [string]$Objet, [string]$Empreinte, [string]$Resultat) {
    [pscustomobject]@{
        Date = (Get-Date).ToString('s'); Type = $Type; Objet = ($Objet -replace '^([=+\-@])', "'`$1")
        SHA256 = $Empreinte; Resultat = $Resultat
    } | Export-Csv -LiteralPath $Journal -Append -NoTypeInformation -Encoding UTF8
}

# ---------- Analyse ----------
function Get-ExtensionSure([string]$Nom) {
    $ext = [IO.Path]::GetExtension($Nom).TrimStart('.').ToLowerInvariant()
    if ($ext -match '^[a-z0-9]{1,10}$') { return $ext }
    return 'bin'
}

function Get-AlertesFichier([string]$Chemin, [string]$NomOrigine) {
    $alertes = New-Object System.Collections.Generic.List[string]
    $ext = Get-ExtensionSure $NomOrigine

    if ($Executables -contains $ext) { $alertes.Add("Type dangereux : un fichier .$ext peut exécuter du code.") }
    if ($NomOrigine -match '\.(pdf|docx?|xlsx?|pptx?|jpe?g|png|txt|zip)\s*\.[a-z0-9]{1,5}$') {
        $alertes.Add('Double extension : technique courante pour déguiser un programme.')
    }
    if ($NomOrigine -match '[\u202A-\u202E\u2066-\u2069]') {
        $alertes.Add("Caractère invisible qui falsifie l'affichage du nom.")
    }

    $octets = New-Object byte[] 4
    $flux = [IO.File]::OpenRead($Chemin)
    try { $lus = $flux.Read($octets, 0, 4) } finally { $flux.Dispose() }
    $estProgramme = ($lus -ge 2 -and $octets[0] -eq 0x4D -and $octets[1] -eq 0x5A)
    $estZip = ($lus -eq 4 -and $octets[0] -eq 0x50 -and $octets[1] -eq 0x4B -and $octets[2] -eq 3 -and $octets[3] -eq 4)

    if ($estProgramme -and ($Executables -notcontains $ext)) {
        $alertes.Add("Le contenu est un programme Windows, malgré l'extension .$ext.")
    }
    if ($estZip) {
        try {
            $archive = [IO.Compression.ZipFile]::OpenRead($Chemin)
            try {
                foreach ($entree in $archive.Entries) {
                    if ($entree.FullName -match 'vbaProject\.bin$') { $alertes.Add('Le document contient des macros.'); break }
                }
            } finally { $archive.Dispose() }
        } catch { $alertes.Add("Archive illisible ou abîmée : contenu non vérifié.") }
    }
    return $alertes.ToArray()
}

# Renvoie : Menace, Propre ou Indisponible
function Get-AvisDefender([string]$Chemin) {
    $outil = Join-Path $env:ProgramFiles 'Windows Defender\MpCmdRun.exe'
    if (-not (Test-Path -LiteralPath $outil)) { return 'Indisponible' }
    try {
        $sortie = (& $outil -Scan -ScanType 3 -File $Chemin -DisableRemediation | Out-String)
        $code = $LASTEXITCODE
    } catch { return 'Indisponible' }
    if ($sortie -match 'found [1-9]\d* threat|Threat information') { return 'Menace' }
    if ($code -eq 0) { return 'Propre' }
    return 'Indisponible'
}

function Test-IpPrivee([Net.IPAddress]$Ip) {
    if ([Net.IPAddress]::IsLoopback($Ip)) { return $true }
    if ($Ip.IsIPv4MappedToIPv6) { $Ip = $Ip.MapToIPv4() }
    $o = $Ip.GetAddressBytes()
    if ($o.Length -eq 4) {
        return ($o[0] -eq 10 -or $o[0] -eq 127 -or $o[0] -eq 0 -or
            ($o[0] -eq 172 -and $o[1] -ge 16 -and $o[1] -le 31) -or
            ($o[0] -eq 192 -and $o[1] -eq 168) -or
            ($o[0] -eq 169 -and $o[1] -eq 254) -or
            ($o[0] -eq 100 -and $o[1] -ge 64 -and $o[1] -le 127))
    }
    return ($Ip.Equals([Net.IPAddress]::IPv6Any) -or $Ip.IsIPv6LinkLocal -or (($o[0] -band 0xFE) -eq 0xFC))
}

function Get-AnalyseLien([string]$Texte) {
    $resultat = @{ Valide = $false; Raison = ''; Url = ''; Hote = ''; Alertes = @() }
    $Texte = $Texte.Trim()
    $uri = $null
    if ($Texte.Length -gt 4096 -or -not [Uri]::TryCreate($Texte, [UriKind]::Absolute, [ref]$uri)) {
        $resultat.Raison = 'Adresse invalide. Elle doit commencer par https:// ou http://.'; return $resultat
    }
    if ($uri.Scheme -ne 'http' -and $uri.Scheme -ne 'https') {
        $resultat.Raison = "Type de lien refusé : $($uri.Scheme)"; return $resultat
    }
    $hote = $uri.IdnHost.ToLowerInvariant().TrimEnd('.')
    $ip = $null
    $estIp = [Net.IPAddress]::TryParse($hote.Trim('[', ']'), [ref]$ip)
    if (($estIp -and (Test-IpPrivee $ip)) -or (-not $estIp -and ($hote -notmatch '\.' -or $hote -match '\.(local|lan|home|internal|localhost)$'))) {
        $resultat.Raison = 'Ce lien vise votre propre réseau : refusé.'; return $resultat
    }
    if ($uri.AbsoluteUri -match '["\s]') { $resultat.Raison = 'Caractères interdits dans le lien.'; return $resultat }

    $alertes = New-Object System.Collections.Generic.List[string]
    if ($uri.Scheme -eq 'http') { $alertes.Add('Connexion non chiffrée (http).') }
    if ($uri.UserInfo) { $alertes.Add("Le lien contient un @ trompeur : le vrai site est $hote.") }
    if ($estIp) { $alertes.Add('Le site est désigné par une adresse IP, sans nom.') }
    if ($hote -match '(^|\.)xn--') { $alertes.Add("Le nom contient des caractères spéciaux pouvant imiter un autre site.") }
    if ($Raccourcisseurs -contains $hote) { $alertes.Add('Lien raccourci : la destination réelle est cachée.') }

    $resultat.Valide = $true; $resultat.Url = $uri.AbsoluteUri
    $resultat.Hote = $hote; $resultat.Alertes = $alertes.ToArray()
    return $resultat
}

# ---------- Sandbox ----------
function New-ConfigSandbox([string]$DossierHote, [bool]$Reseau, [string]$Commande) {
    $hoteXml = [Security.SecurityElement]::Escape($DossierHote)
    $cmdXml  = [Security.SecurityElement]::Escape($Commande)
    $net     = if ($Reseau) { 'Enable' } else { 'Disable' }
    return @"
<Configuration>
  <Networking>$net</Networking>
  <VGpu>Disable</VGpu>
  <ClipboardRedirection>Disable</ClipboardRedirection>
  <PrinterRedirection>Disable</PrinterRedirection>
  <AudioInput>Disable</AudioInput>
  <VideoInput>Disable</VideoInput>
  <ProtectedClient>Enable</ProtectedClient>
  <MappedFolders>
    <MappedFolder>
      <HostFolder>$hoteXml</HostFolder>
      <SandboxFolder>$DossierSas</SandboxFolder>
      <ReadOnly>true</ReadOnly>
    </MappedFolder>
  </MappedFolders>
  <LogonCommand>
    <Command>$cmdXml</Command>
  </LogonCommand>
</Configuration>
"@
}

# Script execute DANS la sandbox pour les liens : bloque le reseau local, puis ouvre Edge.
$ScriptInvite = @'
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Windows.Forms
$continuer = $true
try {
    $prive = '10.0.0.0/8','172.16.0.0/12','192.168.0.0/16','169.254.0.0/16','100.64.0.0/10'
    New-NetFirewallRule -DisplayName 'Sas TCP' -Direction Outbound -Action Block -Protocol TCP -RemoteAddress $prive | Out-Null
    # UDP 53 (DNS) et 67-68 (DHCP) restent ouverts, sinon Internet ne marche plus.
    New-NetFirewallRule -DisplayName 'Sas UDP' -Direction Outbound -Action Block -Protocol UDP -RemoteAddress $prive -RemotePort '1-52','54-66','69-65535' | Out-Null
    if ((Get-Service mpssvc).Status -ne 'Running') { throw 'Pare-feu inactif' }
    if (Get-NetFirewallProfile -PolicyStore ActiveStore | Where-Object { "$($_.Enabled)" -ne 'True' }) { throw 'Profil de pare-feu inactif' }
} catch {
    $r = [System.Windows.Forms.MessageBox]::Show("Le réseau local n'a pas pu être bloqué. Ouvrir le lien quand même ?", 'Sas sécurisé', 'YesNo', 'Warning', 'Button2')
    $continuer = ("$r" -eq 'Yes')
}
if ($continuer) {
    $url = (Get-Content -LiteralPath 'C:\Session\lien.txt' -Raw).Trim()
    if ($url -match '^https?://[^\s"]+$') {
        Start-Process 'msedge.exe' -ArgumentList '--no-first-run', '--inprivate', ('"' + $url + '"')
    }
}
'@

function Test-SandboxOuverte {
    $noms = 'WindowsSandbox','WindowsSandboxClient','WindowsSandboxRemoteSession'
    return [bool](Get-Process -Name $noms -ErrorAction SilentlyContinue)
}

function New-Session {
    $dossier = Join-Path $Sessions ([guid]::NewGuid().ToString('N'))
    # "partage" est le seul dossier visible depuis la sandbox.
    New-Item -ItemType Directory -Path (Join-Path $dossier 'partage') -Force | Out-Null
    return $dossier
}

function Remove-Sessions {
    Get-ChildItem -LiteralPath $Sessions -Directory -ErrorAction SilentlyContinue |
        Where-Object { $_.Name -match '^[0-9a-f]{32}$' } |
        ForEach-Object { Remove-Item -LiteralPath $_.FullName -Recurse -Force -ErrorAction SilentlyContinue }
}

function Start-Sandbox([string]$Session, [bool]$Reseau, [string]$Commande) {
    $wsb = Join-Path $Session 'session.wsb'
    $xml = New-ConfigSandbox (Join-Path $Session 'partage') $Reseau $Commande
    [void][xml]$xml   # refuse une configuration mal formee
    [IO.File]::WriteAllText($wsb, $xml, (New-Object Text.UTF8Encoding $false))

    $exe = Join-Path $env:SystemRoot 'System32\WindowsSandbox.exe'
    if (Test-Path -LiteralPath $exe) { Start-Process -FilePath $exe -ArgumentList ('"' + $wsb + '"') }
    else { Start-Process -FilePath $wsb }

    $limite = (Get-Date).AddSeconds(90)
    while (-not (Test-SandboxOuverte)) {
        if ((Get-Date) -gt $limite) { throw "Windows Sandbox n'a pas démarré. Vérifiez qu'il est activé et que le PC a été redémarré." }
        Start-Sleep -Seconds 1
    }
    # Cinq controles vides de suite : evite de nettoyer pendant un changement de processus.
    $absences = 0
    while ($absences -lt 5) {
        Start-Sleep -Seconds 2
        if (Test-SandboxOuverte) { $absences = 0 } else { $absences++ }
    }
}

function Format-Alertes([string[]]$Alertes) {
    if (-not $Alertes -or $Alertes.Count -eq 0) { return 'Aucun indice suspect trouvé (ce n''est pas une garantie).' }
    return "ATTENTION :`n- " + ($Alertes -join "`n- ")
}

# ---------- Parcours ----------
function Open-Fichier([string]$Chemin) {
    $source = Get-Item -LiteralPath $Chemin -Force
    if ($source.PSIsContainer) { throw 'Choisissez un fichier, pas un dossier.' }
    if ($source.Length -gt $TailleMax) { throw 'Fichier trop volumineux (plus de 1 Go).' }

    $session = New-Session
    $ext     = Get-ExtensionSure $source.Name
    # Nom neutre : le nom d'origine ne peut donc rien injecter.
    $copie   = Join-Path $session "partage\piece_jointe.$ext"
    Copy-Item -LiteralPath $source.FullName -Destination $copie
    if (-not (Test-Path -LiteralPath $copie)) { throw "La copie a disparu : l'antivirus l'a sans doute bloquée." }

    $empreinte = (Get-FileHash -LiteralPath $copie -Algorithm SHA256).Hash
    $avis = Get-AvisDefender $copie
    if ($avis -eq 'Menace') {
        Write-Journal 'Fichier' $source.Name $empreinte 'Refuse : menace detectee'
        [void](Show-Message "Microsoft Defender a détecté une menace dans :`n$($source.Name)`n`nLe fichier ne sera pas ouvert. Supprimez-le." 'Error')
        return
    }
    $alertes = @(Get-AlertesFichier $copie $source.Name)
    if ($avis -eq 'Indisponible') { $alertes += "L'analyse par Microsoft Defender n'a pas pu aboutir." }

    $note = ''
    if ($Office -contains $ext) { $note = "`n`nNote : Office n'est pas installé dans la sandbox. Pour lire ce document, utilisez plutôt Dangerzone." }
    $texte = "Fichier : $($source.Name)`n`n$(Format-Alertes $alertes)$note`n`nL'ouvrir dans la sandbox, sans Internet ?"
    $icone = if ($alertes.Count) { 'Warning' } else { 'Question' }
    if ((Show-Message $texte $icone 'YesNo') -ne 'Yes') { Write-Journal 'Fichier' $source.Name $empreinte 'Annule'; return }

    Write-Journal 'Fichier' $source.Name $empreinte "Ouvert dans la sandbox ($($alertes.Count) alerte(s))"
    Start-Sandbox $session $false "explorer.exe $DossierSas"
}

function Open-Lien {
    $saisie = [Microsoft.VisualBasic.Interaction]::InputBox("Collez le lien à ouvrir dans la sandbox.`n`nPour le copier sans l'ouvrir : clic droit > Copier le lien.", $Titre, '')
    if ([string]::IsNullOrWhiteSpace($saisie)) { return }
    $analyse = Get-AnalyseLien $saisie
    if (-not $analyse.Valide) { [void](Show-Message $analyse.Raison 'Error'); return }

    $texte = "Site réel : $($analyse.Hote)`n`n$(Format-Alertes $analyse.Alertes)`n`nNe saisissez AUCUN mot de passe dans la sandbox : il serait volé comme ailleurs.`n`nOuvrir ce lien ?"
    $icone = if ($analyse.Alertes.Count) { 'Warning' } else { 'Question' }
    if ((Show-Message $texte $icone 'YesNo') -ne 'Yes') { Write-Journal 'Lien' $analyse.Hote '' 'Annule'; return }

    $session = New-Session
    $bom = New-Object Text.UTF8Encoding $true
    [IO.File]::WriteAllText((Join-Path $session 'partage\lien.txt'), $analyse.Url, $bom)
    [IO.File]::WriteAllText((Join-Path $session 'partage\demarrer.ps1'), $ScriptInvite, $bom)
    # Seul le nom du site est journalise : un lien complet peut contenir un jeton prive.
    Write-Journal 'Lien' $analyse.Hote '' "Ouvert dans la sandbox ($($analyse.Alertes.Count) alerte(s))"
    Start-Sandbox $session $true "powershell.exe -NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File $DossierSas\demarrer.ps1"
}

# ---------- Autotest ----------
function Invoke-Autotest {
    $script:Echecs = 0
    function Assert([string]$Nom, [bool]$Ok) {
        if ($Ok) { Write-Host "[OK]    $Nom" -ForegroundColor Green }
        else { Write-Host "[ECHEC] $Nom" -ForegroundColor Red; $script:Echecs++ }
    }
    Assert 'Lien normal accepté' (Get-AnalyseLien 'https://www.example.com/a?b=c').Valide
    foreach ($mauvais in 'javascript:alert(1)','file:///C:/Windows','ms-msdt:/id','http://localhost/','http://192.168.1.1/','http://2130706433/','http://[::1]/','http://routeur/','pas un lien') {
        Assert "Lien refusé : $mauvais" (-not (Get-AnalyseLien $mauvais).Valide)
    }
    $piege = Get-AnalyseLien 'https://banque.fr@site-pirate.example/'
    Assert 'Vrai site trouvé derrière un @' ($piege.Hote -eq 'site-pirate.example' -and $piege.Alertes.Count -ge 1)
    $guillemet = Get-AnalyseLien 'https://example.com/" --autre-option'
    Assert 'Guillemets et espaces neutralisés' (-not $guillemet.Valide -or $guillemet.Url -notmatch '["\s]')

    $xml = [xml](New-ConfigSandbox 'C:\A & B\<x>' $false 'explorer.exe C:\Session')
    Assert 'Configuration correcte avec caractères spéciaux' ($xml.Configuration.MappedFolders.MappedFolder.HostFolder -eq 'C:\A & B\<x>')
    Assert 'Réseau coupé pour les fichiers' ($xml.Configuration.Networking -eq 'Disable')
    Assert 'Dossier en lecture seule' ($xml.Configuration.MappedFolders.MappedFolder.ReadOnly -eq 'true')

    $temp = Join-Path ([IO.Path]::GetTempPath()) ([guid]::NewGuid().ToString('N') + '.tmp')
    try {
        [IO.File]::WriteAllBytes($temp, [byte[]](0x4D,0x5A,0,0))
        Assert 'Programme déguisé en PDF repéré' (@(Get-AlertesFichier $temp 'facture.pdf').Count -eq 1)
        Assert 'Double extension repérée' (@(Get-AlertesFichier $temp 'facture.pdf.exe').Count -eq 2)
        [IO.File]::WriteAllText($temp, 'bonjour')
        Assert 'Fichier texte sans alerte' (@(Get-AlertesFichier $temp 'note.txt').Count -eq 0)
        Assert 'Nom falsifié repéré' (@(Get-AlertesFichier $temp ('a' + [char]0x202E + 'b.txt')).Count -eq 1)
    } finally { Remove-Item -LiteralPath $temp -Force -ErrorAction SilentlyContinue }

    Assert 'Windows Sandbox installé' ((Test-Path (Join-Path $env:SystemRoot 'System32\WindowsSandbox.exe')) -or ($null -ne [Microsoft.Win32.Registry]::ClassesRoot.OpenSubKey('.wsb')))
    if ($script:Echecs) { Write-Host "`n$($script:Echecs) échec(s) : n'utilisez pas encore l'outil." -ForegroundColor Red; exit 1 }
    Write-Host "`nTous les tests sont passés." -ForegroundColor Green
}

# ---------- Demarrage ----------
if ($Test) { Invoke-Autotest; exit 0 }

$verrou = New-Object Threading.Mutex($false, 'Local\SasSecurise')
$acquis = $false
$codeSortie = 0
try {
    try { $acquis = $verrou.WaitOne(0) } catch [Threading.AbandonedMutexException] { $acquis = $true }
    if (-not $acquis -or (Test-SandboxOuverte)) {
        [void](Show-Message "Une sandbox est déjà ouverte. Fermez-la d'abord (une seule à la fois).")
    } else {
        New-Item -ItemType Directory -Path $Sessions -Force | Out-Null
        Remove-Sessions
        if ($Fichier) { Open-Fichier $Fichier }
        elseif ($Lien) { Open-Lien }
        else { [void](Show-Message 'Faites un clic droit sur un fichier, ou utilisez le raccourci « Ouvrir un lien en sécurité ».') }
    }
} catch {
    $codeSortie = 1
    [void](Show-Message "Par sécurité, l'opération a été interrompue.`nN'ouvrez pas cet élément directement sur le PC.`n`n$($_.Exception.Message)" 'Error')
} finally {
    if ($acquis) {
        if (-not (Test-SandboxOuverte)) { Remove-Sessions }
        $verrou.ReleaseMutex()
    }
    $verrou.Dispose()
}
exit $codeSortie
