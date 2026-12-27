#Requires -Version 7.4
[CmdletBinding()]
param(
    [Parameter(Mandatory)] [string] $Directory,
    [switch] $Unsigned,
    [string] $CheckRuntime
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
# Treat SignTool warnings as failures. The unsigned rehearsal expects exit 1.
$PSNativeCommandUseErrorActionPreference = $false
$kits = Join-Path ${env:ProgramFiles(x86)} 'Windows Kits/10/bin'
$tool = Get-ChildItem -LiteralPath $kits -Directory |
    Where-Object Name -Match '^\d+\.\d+\.\d+\.\d+$' |
    Sort-Object { [version]$_.Name } -Descending |
    ForEach-Object { Join-Path $_.FullName 'x64/signtool.exe' } |
    Where-Object { Test-Path -LiteralPath $_ -PathType Leaf } |
    Select-Object -First 1
if (!$tool) { throw 'Install the x64 Windows SDK signing tools.' }
if (!$Unsigned -and [string]::IsNullOrWhiteSpace($env:WINDOWS_PUBLISHER)) {
    throw 'Set WINDOWS_PUBLISHER to the full signing certificate subject.'
}

function Assert-TrustedSignature([string] $Path, [string] $Publisher) {
    & $tool verify /pa /all /tw $Path
    if ($LASTEXITCODE -ne 0) { throw "SignTool rejected $Path" }
    $signature = Get-AuthenticodeSignature -LiteralPath $Path
    if ($signature.Status -ne 'Valid' -or $signature.SignatureType -ne 'Authenticode' -or
        !$signature.TimeStamperCertificate) {
        throw "Invalid Authenticode signature or timestamp for $Path"
    }
    if (![string]::Equals($signature.SignerCertificate.Subject, $Publisher, [StringComparison]::Ordinal)) {
        throw [System.Security.SecurityException]::new("Unexpected publisher for $Path")
    }
}

$version = [IO.File]::ReadAllText((Join-Path $PSScriptRoot '../VERSION')).Trim().Split('-')[0] + '.0'
foreach ($name in 'Sillage.exe', 'SiteInspector.exe', 'sillage.com', 'zeek.exe') {
    $path = Join-Path $Directory $name
    if ($name -ne 'zeek.exe') {
        $info = (Get-Item -LiteralPath $path).VersionInfo
        if ($info.FileVersion -cne $version -or $info.ProductName -cne 'Sillage' -or
            $info.OriginalFilename -cne $name) {
            throw "Unexpected product or version in $name"
        }
    }
    if ($Unsigned) {
        $signature = Get-AuthenticodeSignature -LiteralPath $path
        & $tool verify /pa /all /tw $path *> $null
        if ($LASTEXITCODE -ne 1 -or $signature.Status -ne 'NotSigned') {
            throw "Expected Windows to reject unsigned $name"
        }
        Write-Host "Confirmed unsigned input $name"
    } else {
        Assert-TrustedSignature $path $env:WINDOWS_PUBLISHER
    }
}

# The pinned Python runtime is already signed and timestamped. Verify a copy
# outside the signing directory during rehearsal without executing it.
if ($Unsigned -and $CheckRuntime) {
    $publisher = 'CN=Python Software Foundation, O=Python Software Foundation, L=Beaverton, S=Oregon, C=US'
    Assert-TrustedSignature $CheckRuntime $publisher
    try {
        Assert-TrustedSignature $CheckRuntime 'CN=Python Software Foundation'
        throw 'A partial publisher name matched the signing certificate.'
    } catch [System.Security.SecurityException] {
        Write-Host 'Confirmed trusted timestamped runtime and rejection of a partial publisher name.'
    }
}
exit 0
