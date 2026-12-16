BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '..\src\Analyse.psm1') -Force
    Add-Type -AssemblyName System.IO.Compression
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    function New-Archive([string]$Chemin, [string]$Entree) {
        $zip = [IO.Compression.ZipFile]::Open($Chemin, 'Create')
        try { [void]$zip.CreateEntry($Entree) } finally { $zip.Dispose() }
    }
}

Describe 'Liens' {
    It 'accepte un lien normal' { (Get-AnalyseLien 'https://www.example.com/a?b=c').Valide | Should -BeTrue }
    It 'refuse <_>' -ForEach @(
        'javascript:alert(1)', 'file:///C:/Windows', 'ms-msdt:/id', 'pas un lien', 'http://routeur/',
        'http://localhost/', 'http://127.0.0.1/', 'http://2130706433/', 'http://10.1.2.3/', 'http://172.16.0.1/',
        'http://192.168.1.1/', 'http://169.254.169.254/', 'http://[::1]/', 'http://[fe80::1]/', 'http://[fd00::1]/',
        'http://[::ffff:192.168.1.1]/'
    ) { (Get-AnalyseLien $_).Valide | Should -BeFalse }
    It 'trouve le vrai site derriere un @' {
        $a = Get-AnalyseLien 'https://banque.fr@site-pirate.example/'
        $a.Hote | Should -Be 'site-pirate.example'
        $a.Alertes.Count | Should -BeGreaterThan 0
    }
    It 'neutralise guillemets et espaces' {
        $a = Get-AnalyseLien 'https://example.com/" --autre-option'
        if ($a.Valide) { $a.Url | Should -Not -Match '["\s]' }
    }
}

Describe 'Fichiers' {
    It 'repere un programme deguise en PDF' {
        $f = Join-Path $TestDrive 'a.pdf'; [IO.File]::WriteAllBytes($f, [byte[]](0x4D, 0x5A, 0, 0))
        @(Get-AlertesFichier $f 'facture.pdf').Count | Should -Be 1
    }
    It 'repere une double extension et un nom falsifie' {
        $f = Join-Path $TestDrive 'b.txt'; [IO.File]::WriteAllText($f, 'bonjour')
        @(Get-AlertesFichier $f 'facture.pdf.exe').Count | Should -Be 2
        @(Get-AlertesFichier $f ('a' + [char]0x202E + 'b.txt')).Count | Should -Be 1
        @(Get-AlertesFichier $f 'note.txt').Count | Should -Be 0
    }
    It 'accepte un fichier vide' {
        $f = Join-Path $TestDrive 'vide.txt'; [IO.File]::WriteAllText($f, '')
        @(Get-AlertesFichier $f 'vide.txt').Count | Should -Be 0
    }
    It 'repere <Entree> dans une archive' -ForEach @(
        @{ Entree = 'word/vbaProject.bin'; Nom = 'm.docm' }
        @{ Entree = 'dossier/facture.exe'; Nom = 'p.zip' }
    ) {
        $f = Join-Path $TestDrive $Nom; New-Archive $f $Entree
        @(Get-AlertesFichier $f $Nom).Count | Should -Be 1
    }
}

Describe 'Configuration de la sandbox' {
    BeforeAll { $script:c = ([xml](New-ConfigSandbox 'C:\A & B\<x>' $false 'explorer.exe C:\Session')).Configuration }
    It 'coupe le reseau et garde la lecture seule' {
        $c.Networking | Should -Be 'Disable'
        $c.MappedFolders.MappedFolder.ReadOnly | Should -Be 'true'
    }
    It 'desactive <_>' -ForEach 'VGpu', 'ClipboardRedirection', 'PrinterRedirection', 'AudioInput', 'VideoInput' {
        $c.$_ | Should -Be 'Disable'
    }
    It 'active ProtectedClient' { $c.ProtectedClient | Should -Be 'Enable' }
    It 'echappe les caracteres speciaux' { $c.MappedFolders.MappedFolder.HostFolder | Should -Be 'C:\A & B\<x>' }
}

Describe 'Sites imitateurs' {
    It 'signale <_>' -ForEach 'micros0ft.com', 'mlcrosoft.com', 'rnicrosoft.com', 'microsfot.com', 'micro-soft.com', 'login.paypa1.com', 'paypal-securite.com', 'microsoft.login-verif.example', 'xn--pypal-4ve.com', 'impots.gouv.fr.remboursement.example', 'dupond-sa.fr', 'dupont-sa.com', 'dupont-sa.sharepoint.com', 'ameli-remboursement.fr' { Get-AlerteImitation $_ @('dupont-sa.fr') | Should -Not -BeNullOrEmpty }
    It 'ne signale pas <_>' -ForEach 'www.microsoft.com', 'login.microsoftonline.com', 'google.fr', 'laposte.net', 'www.impots.gouv.fr', 'intranet.dupont-sa.fr', 'example.com', 'wikipedia.org', 'service-public.fr', '8.8.8.8', 'github.com' { Get-AlerteImitation $_ @('dupont-sa.fr') | Should -BeNullOrEmpty }
    It 'fonctionne sans aucun nom configure' { Get-AlerteImitation 'example.com' @() | Should -BeNullOrEmpty }
    It 'bloque un domaine et ses sous-domaines, sans deborder' {
        Test-Domaine 'a.interdit.example' @('interdit.example') | Should -BeTrue
        Test-Domaine 'pasinterdit.example' @('interdit.example') | Should -BeFalse
    }
}

Describe 'Script de la sandbox' {
    BeforeAll { $script:invite = Get-Content (Join-Path $PSScriptRoot '..\src\Invite-Lien.ps1') -Raw -Encoding UTF8 }
    It 'est un script PowerShell valide' {
        $erreurs = $null
        [void][Management.Automation.Language.Parser]::ParseInput($invite, [ref]$null, [ref]$erreurs)
        @($erreurs).Count | Should -Be 0
    }
    It 'bloque le reseau local avant de choisir le DNS et sans proposer de continuer' {
        $invite.IndexOf("'Saspect UDP'") | Should -BeLessThan $invite.IndexOf('# 2. Filtrage DNS')
        ($invite -split '# 2\. Filtrage DNS')[0] | Should -Match "'OK' 'Error'\)\s+exit 1"
    }
}

Describe 'Modele GPO' {
    It 'correspond aux reglages lus par Saspect' {
        $racine = Split-Path $PSScriptRoot -Parent
        $admx = [xml](Get-Content (Join-Path $racine 'gpo\Saspect.admx') -Raw -Encoding UTF8)
        $adml = [xml](Get-Content (Join-Path $racine 'gpo\fr-FR\Saspect.adml') -Raw -Encoding UTF8)
        $code = Get-Content (Join-Path $racine 'src\Saspect.ps1') -Raw -Encoding UTF8
        $textes = @($adml.policyDefinitionResources.resources.stringTable.string | ForEach-Object { $_.id })
        foreach ($p in $admx.policyDefinitions.policies.policy) {
            $code | Should -Match $p.GetAttribute('name')
            $textes | Should -Contain $p.GetAttribute('name')
        }
    }
}
