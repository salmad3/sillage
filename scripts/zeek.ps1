#Requires -Version 7.4
# Build the offline analyzer from an x64 Visual Studio Developer PowerShell.
# Use a new, short build path. Only OutputDirectory\Zeek belongs in the package.
[CmdletBinding()]
param(
    [Parameter(Mandatory)] [string] $OutputDirectory,
    [Parameter(Mandatory)] [string] $BuildDirectory
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $true

function Get-VerifiedSource([string] $Url, [string] $File, [string] $Digest) {
    curl.exe --fail --silent --show-error --location --retry 3 --proto '=https' --output $File $Url
    if ((Get-FileHash -LiteralPath $File -Algorithm SHA256).Hash -ne $Digest) {
        throw "Unexpected SHA-256 for $File"
    }
}

function Expand-ZeekSource([string] $Source) {
    # Windows tar can create file symlinks for directory targets. Recreate
    # Spicy's five include aliases as junctions in this fresh source tree.
    $includes = @{
        '3rdparty/justrx/include/justrx' = '3rdparty/justrx/src/jrx.h'
        'hilti/runtime/include/hilti/rt' = 'hilti/runtime/include/any.h'
        'hilti/toolchain/include/hilti' = 'hilti/toolchain/include/hilti.h'
        'spicy/runtime/include/spicy/rt' = 'spicy/runtime/include/base64.h'
        'spicy/toolchain/include/spicy' = 'spicy/toolchain/include/spicy.h'
    }
    $exclude = @($includes.Keys | ForEach-Object { "--exclude=zeek-9.0.2/auxil/spicy/$_" })
    tar.exe -xzf zeek.tgz -C $Source --strip-components=1 @exclude
    foreach ($name in $includes.Keys) {
        $alias = Join-Path "$Source/auxil/spicy" $name
        $header = Join-Path "$Source/auxil/spicy" $includes[$name]
        $target = Split-Path -Parent $header
        New-Item -ItemType Junction -Path $alias -Target $target | Out-Null
        if (!(Test-Path -LiteralPath (Join-Path $alias (Split-Path -Leaf $header)) -PathType Leaf)) {
            throw "Missing Spicy header under $name"
        }
    }
}

function Copy-ZeekScripts([string] $Root, [string] $Destination) {
    # CMake links built-in plugins into build/scripts. Materialize just the
    # script data so nothing in the package points back to the build host.
    Get-ChildItem -LiteralPath $Root -Recurse -File -FollowSymlink | ForEach-Object {
        if ($_.Extension -in '.zeek', '.sig', '.fp') {
            $target = Join-Path $Destination ([IO.Path]::GetRelativePath($Root, $_.FullName))
            [IO.Directory]::CreateDirectory([IO.Path]::GetDirectoryName($target)) | Out-Null
            [IO.File]::Copy($_.FullName, $target)
        }
    }
}

function Set-LocalEventPipe([string] $Source) {
    # libkqueue opens both ends of this close-notification pipe itself.
    # AppContainers require LOCAL for pipes within the same container.
    $file = Join-Path $Source 'auxil/libkqueue/src/windows/platform.c'
    $original = '\\\\.\\pipe\\libkqueue-close-%lu-%d'
    $local = '\\\\.\\pipe\\LOCAL\\libkqueue-close-%lu-%d'
    $code = [IO.File]::ReadAllText($file)
    if ($code.IndexOf($original) -lt 0 -or $code.IndexOf($original) -ne $code.LastIndexOf($original)) {
        throw 'Unexpected libkqueue close pipe. Review the pinned source.'
    }
    [IO.File]::WriteAllText($file, $code.Replace($original, $local))
}

function Copy-ZeekRuntime([string] $Source, [string] $Destination) {
    $build = Join-Path $Source 'build'
    $scripts = Join-Path $Destination 'scripts'
    Copy-Item -LiteralPath "$build/src/zeek.exe", "$Source/COPYING", "$Source/COPYING-3rdparty" -Destination $Destination
    Copy-ZeekScripts "$Source/scripts" $scripts
    Copy-ZeekScripts "$build/scripts" $scripts
    foreach ($script in @('base/init-default.zeek', 'base/misc/installation.zeek',
                          'base/bif/__load__.zeek', 'base/bif/plugins/__load__.zeek',
                          'builtin-plugins/__load__.zeek')) {
        if (!(Test-Path -LiteralPath "$scripts/$script" -PathType Leaf)) {
            throw "Missing runtime script $script"
        }
    }

    $licenses = [IO.Directory]::CreateDirectory("$Destination/licenses").FullName
    foreach ($file in @('auxil/broker/COPYING', 'auxil/broker/caf/LICENSE',
                        'auxil/libkqueue/LICENSE', 'auxil/libunistd/LICENSE', 'auxil/libunistd/xxhash/LICENSE',
                        'auxil/libunistd/qdecoder/COPYING', 'auxil/libunistd/uuid/COPYING',
                        'auxil/paraglob/COPYING', 'auxil/paraglob/auxil/libaca/LICENSE',
                        'auxil/spicy/LICENSE', 'auxil/spicy/3rdparty/LICENSE.3rdparty',
                        'src/iosource/pcapng/auxil/LightPcapNg/LICENSE')) {
        Copy-Item -LiteralPath "$Source/$file" -Destination (Join-Path $licenses ($file.Replace('/', '-')))
    }
    $share = Join-Path $build 'vcpkg_installed/x64-windows-static/share'
    Get-ChildItem -LiteralPath $share -File -Recurse -Filter copyright | ForEach-Object {
        Copy-Item -LiteralPath $_.FullName -Destination "$licenses/vcpkg-$($_.Directory.Name).txt"
    }
    foreach ($name in 'c-ares', 'libpcap', 'openssl', 'pcre', 'zlib') {
        if (!(Test-Path -LiteralPath "$licenses/vcpkg-$name.txt" -PathType Leaf)) {
            throw "Missing runtime copyright for $name"
        }
    }
}

if (!$IsWindows -or $env:VSCMD_ARG_TGT_ARCH -ne 'x64' -or !$env:VCToolsInstallDir) {
    throw 'Run in an x64 Visual Studio Developer PowerShell on Windows.'
}
$output = [IO.Path]::GetFullPath($OutputDirectory, $PWD.Path)
$package = Join-Path $output 'Zeek'
if (Test-Path -LiteralPath $package) {
    throw "Refusing to replace $package"
}

$work = (New-Item -ItemType Directory -Path $BuildDirectory).FullName
$originalPath = $env:PATH
$originalSources = $env:VCPKG_BINARY_SOURCES
$originalMetrics = $env:VCPKG_DISABLE_METRICS
Push-Location -LiteralPath $work
try {
    Get-VerifiedSource 'https://github.com/zeek/zeek/releases/download/v9.0.2/zeek-9.0.2.tar.gz' 'zeek.tgz' '6436585307912d539ebc57b6bc78e579bc8c5bbed189b56c87ad8f24010a316a'
    Get-VerifiedSource 'https://github.com/lexxmark/winflexbison/releases/download/v2.5.26/win_flex_bison-2.5.26.zip' 'flex.zip' 'd6b348e63ef2a1101298ace92f70db4ce917af9ac85afd4e822bea9aa7f9e18a'
    Expand-Archive -LiteralPath flex.zip -DestinationPath flex
    $source = (New-Item -ItemType Directory -Path 'z').FullName
    Expand-ZeekSource $source
    Set-LocalEventPipe $source

    # The release includes its vcpkg ports and manifest. Pin the executable
    # named in its bootstrap metadata instead of using the runner's vcpkg.
    Get-VerifiedSource 'https://github.com/microsoft/vcpkg-tool/releases/download/2026-05-27/vcpkg.exe' 'z/auxil/vcpkg/vcpkg.exe' 'da75e3312ff6881c89f6171363eedb92933b0f79456cd6ee636316edef860ff7'
    $archives = [IO.Directory]::CreateDirectory("$env:LOCALAPPDATA/vcpkg/archives").FullName
    $env:VCPKG_BINARY_SOURCES = "clear;files,$archives,readwrite"
    $env:VCPKG_DISABLE_METRICS = '1'

    # Zeek needs sed and sh, but Git's POSIX link.exe cannot link MSVC objects.
    $msvc = Join-Path $env:VCToolsInstallDir 'bin/Hostx64/x64'
    $env:PATH = "$msvc;$work\flex;$originalPath;$env:ProgramFiles\Git\usr\bin"
    if ((Get-Command link.exe).Source -ne (Join-Path $msvc 'link.exe')) {
        throw 'The x64 MSVC linker is unavailable.'
    }
    # Use the policy versions declared by Zeek and its bundled projects.
    $options = @('-DCMAKE_BUILD_TYPE=Release', '-DVCPKG_TARGET_TRIPLET=x64-windows-static',
                 '-DENABLE_ZEEK_UNIT_TESTS=no', '-DENABLE_CCACHE=no')
    cmake.exe -S z -B z/build -G Ninja @options
    cmake.exe --build z/build --parallel 4

    [IO.Directory]::CreateDirectory($output) | Out-Null
    $stage = (New-Item -ItemType Directory -Path (Join-Path $output ([IO.Path]::GetRandomFileName()))).FullName
    try {
        Copy-ZeekRuntime $source $stage
        [IO.Directory]::Move($stage, $package)
    } finally {
        if (Test-Path -LiteralPath $stage) {
            Remove-Item -LiteralPath $stage -Recurse -Force
        }
    }
} finally {
    Pop-Location
    $env:PATH = $originalPath
    $env:VCPKG_BINARY_SOURCES = $originalSources
    $env:VCPKG_DISABLE_METRICS = $originalMetrics
}
