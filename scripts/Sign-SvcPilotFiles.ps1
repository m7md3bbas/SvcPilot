<#
.SYNOPSIS
    Authenticode-signs SvcPilot binaries and installers with SHA-256 and an RFC 3161 timestamp.

.DESCRIPTION
    Uses signtool.exe from the Windows SDK. Provide either a certificate from the local store
    (-CertificateThumbprint) or a PFX file (-PfxPath / -PfxPassword). Each file is verified
    after signing; the script exits non-zero on any failure.

.EXAMPLE
    .\Sign-SvcPilotFiles.ps1 -Files .\dist\win-x64\SvcPilot.exe -CertificateThumbprint <thumbprint>

.EXAMPLE
    .\Sign-SvcPilotFiles.ps1 -Files $exe1, $exe2 -PfxPath .\codesign.pfx -PfxPassword (Read-Host -AsSecureString)
#>
[CmdletBinding(DefaultParameterSetName = 'Store')]
param(
    [Parameter(Mandatory)]
    [string[]] $Files,

    [Parameter(Mandatory, ParameterSetName = 'Store')]
    [string] $CertificateThumbprint,

    [Parameter(Mandatory, ParameterSetName = 'Pfx')]
    [string] $PfxPath,

    [Parameter(ParameterSetName = 'Pfx')]
    [securestring] $PfxPassword,

    [string] $TimestampUrl = 'http://timestamp.digicert.com',

    [string] $Description = 'SvcPilot',

    # Lab only: accept a signing chain that is not trusted on this machine (e.g. self-signed test certificate).
    [switch] $AllowUntrustedRoot
)

$ErrorActionPreference = 'Stop'

function Find-SignTool {
    $cmd = Get-Command signtool.exe -ErrorAction SilentlyContinue
    if ($cmd) { return $cmd.Source }

    $kitsRoot = Join-Path ${env:ProgramFiles(x86)} 'Windows Kits\10\bin'
    if (Test-Path $kitsRoot) {
        $found = Get-ChildItem -Path $kitsRoot -Recurse -Filter signtool.exe -ErrorAction SilentlyContinue |
            Where-Object { $_.FullName -match '\\x64\\' } |
            Sort-Object FullName -Descending |
            Select-Object -First 1
        if ($found) { return $found.FullName }
    }

    throw 'signtool.exe not found. Install the Windows 10/11 SDK signing tools.'
}

$signTool = Find-SignTool
$timestampArgs = if ([string]::IsNullOrWhiteSpace($TimestampUrl)) {
    Write-Warning 'No timestamp server: signatures expire with the certificate.'
    @()
}
else {
    @('/td', 'SHA256', '/tr', $TimestampUrl)
}
$identityArgs = if ($PSCmdlet.ParameterSetName -eq 'Store') {
    @('/sha1', ($CertificateThumbprint -replace '[^0-9A-Fa-f]', ''))
}
else {
    if (-not (Test-Path -LiteralPath $PfxPath)) { throw "PFX not found: $PfxPath" }
    $pfxArgs = @('/f', $PfxPath)
    if ($PfxPassword) {
        $plain = [System.Net.NetworkCredential]::new('', $PfxPassword).Password
        if ($plain) { $pfxArgs += @('/p', $plain) }
    }
    $pfxArgs
}

foreach ($file in $Files) {
    if (-not (Test-Path -LiteralPath $file)) { throw "File not found: $file" }

    & $signTool sign /fd SHA256 @timestampArgs /d $Description @identityArgs $file | Out-Host
    if ($LASTEXITCODE -ne 0) { throw "Signing failed for $file (exit $LASTEXITCODE)." }

    $sig = Get-AuthenticodeSignature -LiteralPath $file
    $acceptable = $sig.Status -eq 'Valid' -or ($AllowUntrustedRoot -and $sig.SignerCertificate -and $sig.Status -ne 'HashMismatch')
    if (-not $acceptable) { throw "Signature verification failed for $file ($($sig.Status): $($sig.StatusMessage))." }

    Write-Host ("Signed {0}  [{1}]  {2}" -f (Split-Path $file -Leaf), $sig.Status, $sig.SignerCertificate.Thumbprint)
}
