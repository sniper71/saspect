# Fonctions d'analyse, sans interface ni effet sur le systeme : testees par tests/.
Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.IO.Compression
Add-Type -AssemblyName System.IO.Compression.FileSystem

$DossierSas  = 'C:\Session'
$Executables = 'exe','com','scr','pif','msi','bat','cmd','ps1','vbs','vbe','js','jse','wsf','hta','lnk','jar','reg','dll','cpl','msc','iso','img','vhd','vhdx','url','chm'
$Raccourcisseurs = 'bit.ly','tinyurl.com','t.co','is.gd','cutt.ly','goo.gl','ow.ly','rebrand.ly','shorturl.at'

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
                $macros = $false; $programme = $false
                foreach ($entree in $archive.Entries) {
                    if ($entree.FullName -match 'vbaProject\.bin$') { $macros = $true }
                    if ($Executables -contains (Get-ExtensionSure $entree.Name)) { $programme = $true }
                }
                if ($macros) { $alertes.Add('Le document contient des macros.') }
                if ($programme) { $alertes.Add("L'archive contient un fichier capable d'exécuter du code.") }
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

# ---------- Sites imitateurs ----------
# Services souvent imites. Les noms propres a l'entreprise viennent des reglages.
$MarquesConnues = 'microsoft.com','microsoftonline.com','google.com','paypal.com','amazon.fr','icloud.com','netflix.com','docusign.com','linkedin.com','facebook.com','impots.gouv.fr','antai.gouv.fr','ameli.fr','laposte.fr','chronopost.fr'
# Lettres cyrilliques et grecques d'apparence latine, et leur equivalent.
$LettresPieges = 'асеорхуіјѕԁο'
$LettresVraies = 'aceopxyijsdo'

function Test-Domaine([string]$Hote, [string[]]$Domaines) {
    foreach ($d in $Domaines) { if ($d -and ($Hote -eq $d -or $Hote.EndsWith(".$d"))) { return $true } }
    return $false
}

# Partie distinctive d'un nom : "microsoft" pour login.microsoft.com, "impots" pour www.impots.gouv.fr
function Get-NomPrincipal([string]$Hote) {
    $p = @($Hote.Split('.'))
    if ($p.Count -lt 2) { return $Hote }
    if ($p.Count -ge 3 -and $p[-1].Length -eq 2 -and $p[-2] -in 'gouv','co','com','org','net','ac','asso') { return $p[-3] }
    return $p[-2]
}

# Ramene les lettres qui se ressemblent a une meme forme.
function Get-FormeVisuelle([string]$Nom) {
    if ($Nom.StartsWith('xn--')) {
        try { $Nom = (New-Object Globalization.IdnMapping).GetUnicode($Nom) } catch { Write-Verbose 'Nom international illisible.' }
    }
    $b = New-Object Text.StringBuilder
    foreach ($c in $Nom.ToLowerInvariant().Normalize([Text.NormalizationForm]::FormD).ToCharArray()) {
        if ([Globalization.CharUnicodeInfo]::GetUnicodeCategory($c) -eq 'NonSpacingMark') { continue }
        $i = $LettresPieges.IndexOf($c)
        if ($i -ge 0) { $c = $LettresVraies[$i] }
        [void]$b.Append($c)
    }
    return $b.ToString().Replace('rn', 'm').Replace('vv', 'w').Replace('0', 'o').Replace('1', 'l').Replace('i', 'l').Replace('3', 'e').Replace('5', 's')
}

# Vrai si les deux noms different d'une seule faute : lettre ajoutee, oubliee, changee ou inversee.
function Test-UneFaute([string]$A, [string]$B) {
    if ($A.Length -gt $B.Length) { $A, $B = $B, $A }
    if ($B.Length - $A.Length -gt 1 -or $A -ceq $B) { return $false }
    $i = 0
    while ($i -lt $A.Length -and $A[$i] -ceq $B[$i]) { $i++ }
    if ($A.Length -lt $B.Length) { return ($A.Substring($i) -ceq $B.Substring($i + 1)) }
    if ($A.Substring($i + 1) -ceq $B.Substring($i + 1)) { return $true }
    return ($i + 1 -lt $A.Length -and $A[$i] -ceq $B[$i + 1] -and $A[$i + 1] -ceq $B[$i] -and $A.Substring($i + 2) -ceq $B.Substring($i + 2))
}

# Renvoie un avertissement, ou une chaine vide.
function Get-AlerteImitation([string]$Hote, [string[]]$NomsProteges) {
    $ip = $null
    if ([Net.IPAddress]::TryParse($Hote, [ref]$ip)) { return '' }
    $Hote = $Hote.ToLowerInvariant()
    $tous = @(@($NomsProteges) + $MarquesConnues | Where-Object { $_ })
    if (Test-Domaine $Hote $tous) { return '' }

    $nom = Get-NomPrincipal $Hote
    $forme = (Get-FormeVisuelle $nom).Replace('-', '')
    $parties = @($Hote.Split('.') | Where-Object { $_ } | ForEach-Object { "-$(Get-FormeVisuelle $_)-" })
    foreach ($vrai in $tous) {
        $nomVrai = Get-NomPrincipal $vrai
        $formeVraie = (Get-FormeVisuelle $nomVrai).Replace('-', '')
        if ($nom -ceq $nomVrai) {
            # google.fr ou laposte.net sont legitimes : seuls les noms de l'entreprise sont stricts.
            if ($NomsProteges -contains $vrai) { return "Même nom que $vrai, mais avec une autre terminaison : ce n'est pas le site habituel." }
            continue
        }
        if ($forme -ceq $formeVraie -or ($formeVraie.Length -ge 6 -and (Test-UneFaute $forme $formeVraie))) {
            return "Ce nom imite $vrai : probable tentative d'hameçonnage."
        }
        $motif = "-$(Get-FormeVisuelle $nomVrai)-"
        if ($formeVraie.Length -ge 4 -and @($parties | Where-Object { $_.Contains($motif) }).Count) {
            return "L'adresse contient le nom de $vrai, mais le site ne lui appartient pas."
        }
    }
    return ''
}

# ---------- Configuration de la sandbox ----------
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

Export-ModuleMember -Function * -Variable DossierSas
