#Requires -Version 5.1
# Recoit un lien de l'extension (Native Messaging), le controle, puis lance Saspect.
# La sortie standard est reservee a la reponse : ne rien y ecrire d'autre.
Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$TailleMax = 16384

function Read-Octets([IO.Stream]$Flux, [int]$Nombre) {
    $tampon = New-Object byte[] $Nombre
    $recus = 0
    while ($recus -lt $Nombre) {
        $n = $Flux.Read($tampon, $recus, $Nombre - $recus)
        if ($n -le 0) { throw 'Message incomplet.' }
        $recus += $n
    }
    return ,$tampon
}

function Send-Reponse([bool]$Ok, [string]$Raison) {
    $json = ConvertTo-Json -Compress -InputObject @{ ok = $Ok; raison = $Raison }
    $octets = [Text.Encoding]::UTF8.GetBytes($json)
    $sortie = [Console]::OpenStandardOutput()
    $sortie.Write([BitConverter]::GetBytes([int]$octets.Length), 0, 4)
    $sortie.Write($octets, 0, $octets.Length)
    $sortie.Flush()
}

try {
    Import-Module (Join-Path $PSScriptRoot 'Analyse.psm1') -Force
    $entree = [Console]::OpenStandardInput()
    $taille = [BitConverter]::ToUInt32((Read-Octets $entree 4), 0)
    if ($taille -eq 0 -or $taille -gt $TailleMax) { throw 'Taille de message refusée.' }
    $message = ConvertFrom-Json ([Text.Encoding]::UTF8.GetString((Read-Octets $entree ([int]$taille))))
    if (-not $message.PSObject.Properties['url'] -or $message.url -isnot [string]) { throw 'Message invalide.' }

    $analyse = Get-AnalyseLien $message.url
    if (-not $analyse.Valide) { Send-Reponse $false $analyse.Raison; exit 0 }

    # Base64 : le lien ne peut pas ajouter d'option a la ligne de commande.
    $code = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($analyse.Url))
    $ps = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
    $politique = "$(Get-ExecutionPolicy -Scope Process)"
    if ($politique -notin 'AllSigned', 'Bypass') { $politique = 'RemoteSigned' }
    $arguments = "-NoProfile -ExecutionPolicy $politique -WindowStyle Hidden -File `"$(Join-Path $PSScriptRoot 'Saspect.ps1')`" -LienCode $code"
    Start-Process -FilePath $ps -ArgumentList $arguments -WindowStyle Hidden
    Send-Reponse $true ''
} catch {
    Send-Reponse $false "$($_.Exception.Message)"
}
exit 0
