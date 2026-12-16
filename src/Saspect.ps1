#Requires -Version 5.1
<#
  Saspect : ouvre une piece jointe ou un lien dans Windows Sandbox.
  Principe : en cas d'erreur ou de doute technique, rien n'est ouvert sur le PC.

  Saspect.ps1 -Fichier "C:\chemin\fichier.pdf"
  Saspect.ps1 -Lien                (propose le lien du presse-papiers)
  Saspect.ps1 -LienCode <base64>   (appel par l'extension du navigateur)
  Saspect.ps1 -Test      (autotest, n'ouvre pas la sandbox)
#>
param(
    [string]$Fichier,
    [switch]$Lien,
    [string]$LienCode,
    [switch]$Test
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Windows.Forms
Add-Type -AssemblyName System.Drawing
Add-Type -AssemblyName Microsoft.VisualBasic

Import-Module (Join-Path $PSScriptRoot 'Analyse.psm1') -Force

$Version     = '0.4.1-dev'
$Titre       = 'Saspect'
$Racine      = Join-Path $env:LOCALAPPDATA 'Saspect'
$Sessions    = Join-Path $Racine 'sessions'
$Journal     = Join-Path $Racine 'journal.csv'
$TailleMax   = 1GB
$Office      = 'doc','docx','docm','dot','dotm','xls','xlsx','xlsm','xlsb','xlam','ppt','pptx','pptm','rtf','odt','ods','odp','one'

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

# ---------- Reglages ----------
# Lus uniquement dans HKLM\SOFTWARE\Policies : un compte standard ne peut pas les modifier.
function Get-Reglages {
    $r = @{ NomsProteges = @(); SitesInterdits = @(); ExtensionsRefusees = @(); AdresseSignalement = ''; FiltrageDns = 'Quad9'; Ignores = @() }
    $cle = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey('SOFTWARE\Policies\Saspect')
    if ($null -eq $cle) { return $r }
    try {
        $formats = @{
            NomsProteges       = '^[a-z0-9-]+(\.[a-z0-9-]+)+$'
            SitesInterdits     = '^[a-z0-9-]+(\.[a-z0-9-]+)+$'
            ExtensionsRefusees = '^[a-z0-9]{1,10}$'
        }
        foreach ($nom in $formats.Keys) {
            foreach ($v in @($cle.GetValue($nom, @()))) {
                $v = "$v".Trim().TrimStart('.').ToLowerInvariant()
                if (-not $v) { continue }
                if ($v -match $formats[$nom]) { $r[$nom] += $v } else { $r.Ignores += "$nom : $v" }
            }
        }
        $mail = "$($cle.GetValue('AdresseSignalement', ''))".Trim()
        if ($mail -match '^[A-Za-z0-9._+-]+@[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)+$') { $r.AdresseSignalement = $mail }
        elseif ($mail) { $r.Ignores += "AdresseSignalement : $mail" }
        $dns = "$($cle.GetValue('FiltrageDns', 'Quad9'))".Trim()
        if ($dns -in 'Quad9', 'Entreprise') { $r.FiltrageDns = $dns } else { $r.Ignores += "FiltrageDns : $dns" }
    } finally { $cle.Close() }
    return $r
}

# Prepare un message dans la messagerie de la personne, qui reste libre de l'envoyer.
function Send-Signalement([string]$Quoi, [string[]]$Alertes, [string]$Empreinte) {
    # Les points sont neutralises pour que le nom du site ne devienne pas un lien cliquable.
    $sur = $Quoi.Replace('.', '[.]')
    if ($sur.Length -gt 300) { $sur = $sur.Substring(0, 300) + '...' }
    $corps = "Bonjour,`r`n`r`nSaspect m'a averti au sujet de cet élément :`r`n$sur`r`n"
    if ($Empreinte) { $corps += "SHA-256 : $Empreinte`r`n" }
    foreach ($a in $Alertes) { if ($a) { $corps += "- $a`r`n" } }
    $corps += "`r`nPoste : $env:COMPUTERNAME`r`nD'où vient cet élément (expéditeur, site...) : "
    $sujet = [Uri]::EscapeDataString('Signalement Saspect')
    Start-Process "mailto:$($Reglages.AdresseSignalement)?subject=$sujet&body=$([Uri]::EscapeDataString($corps))"
}

# Rend visibles les caracteres qui falsifient l'affichage d'un nom.
function Format-Nom([string]$Nom) {
    return ($Nom -replace '[\u0000-\u001F\u200B-\u200F\u202A-\u202E\u2066-\u2069]', '[caractère caché]')
}

# Fenetre de decision. Renvoie $true seulement si la personne clique sur "Ouvrir".
# Avec -Bloque, il n'y a pas de bouton pour ouvrir.
function Show-Verdict([string]$Quoi, [string[]]$Alertes, [string]$Note, [string]$Empreinte = '', [switch]$Bloque) {
    $nombre = @($Alertes | Where-Object { $_ }).Count
    $f = New-Object System.Windows.Forms.Form
    try {
        $f.Text = $Titre; $f.TopMost = $true; $f.StartPosition = 'CenterScreen'
        $f.FormBorderStyle = 'FixedDialog'; $f.MaximizeBox = $false; $f.MinimizeBox = $false
        $f.Font = New-Object System.Drawing.Font('Segoe UI', 10)
        $f.AutoSize = $true; $f.AutoSizeMode = 'GrowAndShrink'
        $f.BackColor = [System.Drawing.Color]::White

        $pile = New-Object System.Windows.Forms.FlowLayoutPanel
        $pile.FlowDirection = 'TopDown'; $pile.WrapContents = $false; $pile.AutoSize = $true
        $pile.Padding = New-Object System.Windows.Forms.Padding 16

        # Jamais de vert : l'absence d'indice ne prouve pas que l'element est sur.
        $bandeau = New-Object System.Windows.Forms.Label
        $bandeau.AutoSize = $false; $bandeau.Width = 480; $bandeau.Height = 44
        $bandeau.TextAlign = 'MiddleCenter'; $bandeau.ForeColor = [System.Drawing.Color]::White
        $bandeau.Font = New-Object System.Drawing.Font('Segoe UI', 12, [System.Drawing.FontStyle]::Bold)
        if ($Bloque) {
            $bandeau.Text = 'Bloqué par Saspect'
            $bandeau.BackColor = [System.Drawing.Color]::FromArgb(179, 38, 30)
        } elseif ($nombre -ge 1) {
            $bandeau.Text = "$nombre indice(s) suspect(s)"
            $bandeau.BackColor = [System.Drawing.Color]::FromArgb(179, 38, 30)
        } else {
            $bandeau.Text = 'Aucun indice trouvé, sans garantie'
            $bandeau.BackColor = [System.Drawing.Color]::FromArgb(55, 71, 99)
        }
        $pile.Controls.Add($bandeau)

        # Zone de texte et non etiquette : un nom tres long reste lisible en entier.
        $nom = New-Object System.Windows.Forms.TextBox
        $nom.Multiline = $true; $nom.ReadOnly = $true; $nom.ScrollBars = 'Vertical'
        $nom.Width = 480; $nom.Height = 52; $nom.TabStop = $false; $nom.Text = $Quoi
        $pile.Controls.Add($nom)

        $lignes = @($Alertes | Where-Object { $_ } | ForEach-Object { "- $_" })
        if ($Note) { $lignes += $Note }
        foreach ($ligne in $lignes) {
            $e = New-Object System.Windows.Forms.Label
            $e.AutoSize = $true; $e.UseMnemonic = $false
            $e.MaximumSize = New-Object System.Drawing.Size(480, 0)
            $e.Margin = New-Object System.Windows.Forms.Padding(3, 6, 3, 0)
            $e.Text = $ligne
            $pile.Controls.Add($e)
        }

        $boutons = New-Object System.Windows.Forms.FlowLayoutPanel
        $boutons.AutoSize = $true; $boutons.Margin = New-Object System.Windows.Forms.Padding(0, 16, 0, 0)
        $annuler = New-Object System.Windows.Forms.Button
        $annuler.Text = $(if ($Bloque) { 'Fermer' } else { 'Annuler' }); $annuler.AutoSize = $true; $annuler.DialogResult = 'Cancel'
        $ouvrir = New-Object System.Windows.Forms.Button
        $ouvrir.Text = 'Ouvrir dans la sandbox'; $ouvrir.AutoSize = $true; $ouvrir.DialogResult = 'OK'
        $boutons.Controls.Add($annuler)
        if ($Reglages.AdresseSignalement) {
            $signaler = New-Object System.Windows.Forms.Button
            $signaler.Text = "Signaler à l'informatique"; $signaler.AutoSize = $true; $signaler.DialogResult = 'Retry'
            $boutons.Controls.Add($signaler)
        }
        if (-not $Bloque) { $boutons.Controls.Add($ouvrir) }
        $pile.Controls.Add($boutons)

        $f.Controls.Add($pile)
        $f.CancelButton = $annuler
        $f.ActiveControl = $annuler
        $choix = $f.ShowDialog().ToString()
    } finally { $f.Dispose() }
    if ($choix -eq 'Retry') { Send-Signalement $Quoi $Alertes $Empreinte; return $false }
    return ($choix -eq 'OK' -and -not $Bloque)
}

function Write-Journal([string]$Type, [string]$Objet, [string]$Empreinte, [string]$Resultat) {
    [pscustomobject]@{
        Date = (Get-Date).ToString('s'); Type = $Type; Objet = ($Objet -replace '^([=+\-@])', "'`$1")
        SHA256 = $Empreinte; Resultat = $Resultat
    } | Export-Csv -LiteralPath $Journal -Append -NoTypeInformation -Encoding UTF8
    # Journal Windows : peut etre centralise par transfert d'evenements, sans partage reseau.
    try {
        $refus = $Resultat -like 'Refuse*'
        Write-EventLog -LogName Application -Source Saspect -EventId $(if ($refus) { 1001 } else { 1000 }) `
            -EntryType $(if ($refus) { 'Warning' } else { 'Information' }) `
            -Message "Type : $Type`nObjet : $(Format-Nom $Objet)`nSHA256 : $Empreinte`nResultat : $Resultat"
    } catch { Write-Verbose "Journal Windows indisponible : $($_.Exception.Message)" }
}

# ---------- Sandbox ----------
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

    $limite = (Get-Date).AddSeconds(180)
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
    if ($Reglages.ExtensionsRefusees -contains $ext) {
        Write-Journal 'Fichier' $source.Name $empreinte "Refuse : type .$ext interdit"
        [void](Show-Verdict "Fichier : $(Format-Nom $source.Name)" @("Les fichiers .$ext sont interdits par votre entreprise.") '' $empreinte -Bloque)
        return
    }
    $avis = Get-AvisDefender $copie
    if ($avis -eq 'Menace') {
        Write-Journal 'Fichier' $source.Name $empreinte 'Refuse : menace detectee'
        [void](Show-Verdict "Fichier : $(Format-Nom $source.Name)" @('Microsoft Defender a détecté une menace.') "N'ouvrez pas ce fichier et supprimez-le." $empreinte -Bloque)
        return
    }
    $alertes = @(Get-AlertesFichier $copie $source.Name)
    if ($avis -eq 'Indisponible') { $alertes += "L'analyse par Microsoft Defender n'a pas pu aboutir." }

    $note = 'Internet sera coupé dans la sandbox.'
    if ($Office -contains $ext) { $note += " Office n'y est pas installé : pour lire ce document, utilisez plutôt Dangerzone." }
    if (-not (Show-Verdict "Fichier : $(Format-Nom $source.Name)" $alertes $note $empreinte)) { Write-Journal 'Fichier' $source.Name $empreinte 'Annule'; return }

    Write-Journal 'Fichier' $source.Name $empreinte "Ouvert dans la sandbox ($($alertes.Count) alerte(s))"
    Start-Sandbox $session $false "explorer.exe $DossierSas"
}

function Get-LienPressePapiers {
    try {
        $texte = [System.Windows.Forms.Clipboard]::GetText()
        if ((Get-AnalyseLien $texte).Valide) { return $texte.Trim() }
    } catch { Write-Verbose 'Presse-papiers indisponible.' }
    return ''
}

function Open-Lien([string]$Adresse) {
    if (-not $Adresse) {
        $Adresse = [Microsoft.VisualBasic.Interaction]::InputBox("Lien à ouvrir dans la sandbox.`n`nPour copier un lien sans l'ouvrir : clic droit > Copier le lien.", $Titre, (Get-LienPressePapiers))
    }
    if ([string]::IsNullOrWhiteSpace($Adresse)) { return }
    $analyse = Get-AnalyseLien $Adresse
    if (-not $analyse.Valide) {
        Write-Journal 'Lien' '' '' 'Refuse : lien invalide ou reseau interne'
        [void](Show-Message $analyse.Raison 'Error'); return
    }
    if (Test-Domaine $analyse.Hote $Reglages.SitesInterdits) {
        Write-Journal 'Lien' $analyse.Hote '' 'Refuse : site interdit'
        [void](Show-Verdict "Site réel : $($analyse.Hote)" @('Ce site est interdit par votre entreprise.') '' -Bloque)
        return
    }
    $imitation = Get-AlerteImitation $analyse.Hote $Reglages.NomsProteges
    if ($imitation) { $analyse.Alertes = @($imitation) + $analyse.Alertes }
    $note = 'Ne saisissez AUCUN mot de passe dans la sandbox : il serait volé comme ailleurs.'
    if (-not (Show-Verdict "Site réel : $($analyse.Hote)" $analyse.Alertes $note)) { Write-Journal 'Lien' $analyse.Hote '' 'Annule'; return }

    $session = New-Session
    $bom = New-Object Text.UTF8Encoding $true
    [IO.File]::WriteAllText((Join-Path $session 'partage\lien.txt'), $analyse.Url, $bom)
    [IO.File]::WriteAllText((Join-Path $session 'partage\dns.txt'), $Reglages.FiltrageDns, $bom)
    Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'Invite-Lien.ps1') -Destination (Join-Path $session 'partage\demarrer.ps1')
    # Seul le nom du site est journalise : un lien complet peut contenir un jeton prive.
    Write-Journal 'Lien' $analyse.Hote '' "Ouvert dans la sandbox ($($analyse.Alertes.Count) alerte(s))"
    Start-Sandbox $session $true "powershell.exe -NoProfile -ExecutionPolicy Bypass -File $DossierSas\demarrer.ps1"
}

# ---------- Autotest ----------
function Invoke-Autotest {
    Write-Host "Saspect $Version"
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

    Assert 'Site imitateur repéré' ([bool](Get-AlerteImitation 'micros0ft.com' @()))
    Assert 'Vrai site non signalé' (-not (Get-AlerteImitation 'login.microsoftonline.com' @()))
    $r = Get-Reglages
    Write-Host "        Réglages : $($r.NomsProteges.Count) nom(s) protégé(s), $($r.SitesInterdits.Count) site(s) interdit(s), $($r.ExtensionsRefusees.Count) type(s) refusé(s), signalement : $(if ($r.AdresseSignalement) { $r.AdresseSignalement } else { 'désactivé' }), DNS : $($r.FiltrageDns)"
    Assert "Réglages tous valides $($r.Ignores -join ' ; ')" ($r.Ignores.Count -eq 0)
    Assert 'Windows Sandbox installé' ((Test-Path (Join-Path $env:SystemRoot 'System32\WindowsSandbox.exe')) -or ($null -ne [Microsoft.Win32.Registry]::ClassesRoot.OpenSubKey('.wsb')))
    if ($script:Echecs) { Write-Host "`n$($script:Echecs) échec(s) : n'utilisez pas encore l'outil." -ForegroundColor Red; exit 1 }
    Write-Host "`nTous les tests sont passés." -ForegroundColor Green
}

# ---------- Demarrage ----------
if ($Test) { Invoke-Autotest; exit 0 }

$verrou = New-Object Threading.Mutex($false, 'Local\Saspect')
$acquis = $false
$codeSortie = 0
try {
    $Reglages = Get-Reglages
    try { $acquis = $verrou.WaitOne(0) } catch [Threading.AbandonedMutexException] { $acquis = $true }
    if (-not $acquis -or (Test-SandboxOuverte)) {
        [void](Show-Message "Une sandbox est déjà ouverte. Fermez-la d'abord (une seule à la fois).")
    } else {
        New-Item -ItemType Directory -Path $Sessions -Force | Out-Null
        Remove-Sessions
        if ($Fichier) { Open-Fichier $Fichier }
        elseif ($LienCode) { Open-Lien ([Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($LienCode))) }
        elseif ($Lien) { Open-Lien '' }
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
