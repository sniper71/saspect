BeforeAll {
    $script:racine = Split-Path $PSScriptRoot -Parent
    $script:m = Get-Content (Join-Path $racine 'extension\manifest.json') -Raw -Encoding UTF8 | ConvertFrom-Json

    # Lance le vrai programme et lui parle comme le ferait Chrome.
    function Send-Message([byte[]]$Corps, [int]$Taille = -1) {
        if ($Taille -lt 0) { $Taille = $Corps.Length }
        $i = New-Object Diagnostics.ProcessStartInfo
        $i.FileName = "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe"
        $i.Arguments = "-NoProfile -NonInteractive -ExecutionPolicy Bypass -File `"$racine\src\Hote-Navigateur.ps1`""
        $i.UseShellExecute = $false; $i.RedirectStandardInput = $true; $i.RedirectStandardOutput = $true
        $p = [Diagnostics.Process]::Start($i)
        $e = $p.StandardInput.BaseStream
        $e.Write([BitConverter]::GetBytes($Taille), 0, 4); $e.Write($Corps, 0, $Corps.Length); $e.Flush(); $e.Close()
        $tampon = New-Object IO.MemoryStream
        $p.StandardOutput.BaseStream.CopyTo($tampon)
        if (-not $p.WaitForExit(30000)) { $p.Kill(); throw 'Le programme ne repond pas.' }
        $o = $tampon.ToArray()
        [BitConverter]::ToInt32($o, 0) | Should -Be ($o.Length - 4)
        return ([Text.Encoding]::UTF8.GetString($o, 4, $o.Length - 4) | ConvertFrom-Json)
    }
}

Describe 'Extension' {
    It 'ne demande que les droits necessaires' {
        ($m.permissions | Sort-Object) -join ',' | Should -Be 'contextMenus,nativeMessaging'
        $m.PSObject.Properties.Name | Should -Not -Contain 'host_permissions'
        $m.PSObject.Properties.Name | Should -Not -Contain 'content_scripts'
    }
    It "a l'identifiant attendu par l'installateur" {
        $h = [Security.Cryptography.SHA256]::Create().ComputeHash([Convert]::FromBase64String($m.key))
        $id = -join ($h[0..15] | ForEach-Object { [char](97 + ($_ -shr 4)); [char](97 + ($_ -band 15)) })
        Get-Content (Join-Path $racine 'Installer.ps1') -Raw | Should -Match $id
    }
}

Describe 'Liaison avec le navigateur' {
    It 'refuse <_>' -ForEach @(
        '{"url":"javascript:alert(1)"}', '{"url":"http://192.168.1.1/"}', '{"url":["https://example.com"]}', '{"autre":1}', 'pas du json'
    ) { (Send-Message ([Text.Encoding]::UTF8.GetBytes($_))).ok | Should -BeFalse }
    It 'refuse un message trop gros' { (Send-Message ([byte[]](1, 2)) 999999).ok | Should -BeFalse }
    It 'refuse un message tronque' { (Send-Message ([byte[]](1, 2)) 50).ok | Should -BeFalse }
}

Describe 'Programme principal' {
    It "se charge et passe l'autotest (hors sandbox, absente des serveurs)" {
        $s = & "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -ExecutionPolicy Bypass -File "$racine\src\Saspect.ps1" -Test
        @($s -match '^\[OK\]').Count | Should -BeGreaterOrEqual 19
        @($s -match '^\[ECHEC\]' -notmatch 'Windows Sandbox').Count | Should -Be 0
    }
}
