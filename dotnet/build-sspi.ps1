#!/usr/bin/env pwsh
<#
.SYNOPSIS
Builds the Devolutions.Sspi NuGet package from the sspi-rs submodule and publishes it to the local feed, target/nuget.

.DESCRIPTION
The C# projects use the sspi-rs commit that this repository pins, which nuget.org does not have. NuGet.config takes
Devolutions.Sspi from the local feed only.

The version is the one that Devolutions.IronMeta.Security references. It ends with the sspi-rs commit
(2026.12.22-ironmeta.g3fa87f5), and this script builds exactly that commit, without uncommitted changes. To move to
another commit, run this with the new version, then change the reference.

Native code is built for this machine's platform. The package is for development: its Linux library needs a glibc as
recent as the one it was built with.

.PARAMETER Version
The version to build, instead of the referenced one.

.PARAMETER WslDistribution
On Windows, also build the linux-x64 library, in this WSL distribution.

.PARAMETER Force
Build even if the feed already has this version.
#>
param(
    [string] $Version,
    [string] $WslDistribution,
    [switch] $Force
)

$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $true

$root = Split-Path $PSScriptRoot
$submodule = Join-Path $root 'sspi-rs'
$feed = Join-Path $root 'target' 'nuget'

if (-not $Version) {
    $project = Join-Path $PSScriptRoot 'common' 'src' 'Devolutions.IronMeta.Security' 'Devolutions.IronMeta.Security.csproj'
    $Version = (Select-Xml -Path $project -XPath '//PackageReference[@Include="Devolutions.Sspi"]/@Version').Node.Value
}
if ($Version -notmatch '-ironmeta\.g(?<commit>[0-9a-f]{7,40})$') {
    throw "The Devolutions.Sspi version '$Version' does not end with -ironmeta.g<sspi-rs commit>."
}
$commit = $Matches.commit

$package = Join-Path $feed "Devolutions.Sspi.$Version.nupkg"
if ((Test-Path $package) -and -not $Force) {
    Write-Host "$package is up to date."
    return
}

if (-not (Test-Path (Join-Path $submodule 'Cargo.toml'))) {
    throw 'The sspi-rs submodule is missing. Run: git submodule update --init sspi-rs'
}

# A directory per commit: Cargo compares timestamps, and those of an export are the commit's, older than the last build.
$work = Join-Path $root 'target' 'sspi-nuget'
$source = Join-Path $work $commit
$runtimes = Join-Path $source 'runtimes'
if (Test-Path $source) { Remove-Item $source -Recurse -Force }
New-Item -ItemType Directory -Force $source, $feed | Out-Null
$archive = Join-Path $work "$commit.tar"
git -C $submodule archive --format=tar "--output=$archive" $commit
[System.Formats.Tar.TarFile]::ExtractToDirectory($archive, $source, $true)
Remove-Item $archive

function Copy-Native([string] $Library, [string] $Rid, [string] $Name) {
    $directory = Join-Path $runtimes $Rid 'native'
    New-Item -ItemType Directory -Force $directory | Out-Null
    Copy-Item $Library (Join-Path $directory $Name)
}

# The same profile and features as sspi-rs's own packages (.github/workflows/build-native.yml).
$architecture = "$([Runtime.InteropServices.RuntimeInformation]::OSArchitecture)".ToLowerInvariant()
$arguments = @('build', '--locked', '-p', 'sspi-ffi', '--profile', 'ffi-production')
$target = Join-Path $work 'build'
Push-Location $source
$rustFlags = $env:RUSTFLAGS
try {
    if ($IsWindows) {
        $env:RUSTFLAGS = '-C target-feature=+crt-static'
        cargo @arguments --features tsssp --target-dir $target
        Copy-Native (Join-Path $target 'ffi-production' 'sspi.dll') "win-$architecture" 'DevolutionsSspi.dll'
    }
    elseif ($IsMacOS) {
        cargo @arguments --target-dir $target
        Copy-Native (Join-Path $target 'ffi-production' 'libsspi.dylib') "osx-$architecture" 'libDevolutionsSspi.dylib'
    }
    else {
        cargo @arguments --target-dir $target
        Copy-Native (Join-Path $target 'ffi-production' 'libsspi.so') "linux-$architecture" 'libDevolutionsSspi.so'
    }

    if ($WslDistribution) {
        $command = "cargo $arguments --target-dir ~/.cache/ironmeta/sspi && cp ~/.cache/ironmeta/sspi/ffi-production/libsspi.so ."
        wsl.exe --distribution $WslDistribution --cd $source -- bash -lc $command
        Copy-Native (Join-Path $source 'libsspi.so') 'linux-x64' 'libDevolutionsSspi.so'
    }
}
finally {
    $env:RUSTFLAGS = $rustFlags
    Pop-Location
}

$managed = Join-Path $source 'ffi' 'dotnet' 'Devolutions.Sspi' 'Devolutions.Sspi.csproj'

# The package's targets copy the libraries of every architecture: skip those that this package does not have.
$targets = Join-Path (Split-Path $managed) 'Devolutions.Sspi.targets'
$content = (Get-Content $targets -Raw) -replace '<Content Condition="(.+?)" Include="(.+?)">',
    '<Content Condition="($1) AND Exists(''$2'')" Include="$2">'
Set-Content $targets $content -NoNewline

# From here, so that global.json picks the SDK.
Push-Location $PSScriptRoot
try { dotnet build $managed -c Release "-p:Version=$Version" "-p:RuntimesPath=$runtimes" "-p:PackageOutputPath=$feed" }
finally { Pop-Location }
if (-not (Test-Path $package)) { throw "The build did not produce $package." }

# NuGet does not look at the feed again for a version that it has already extracted.
$cache = (dotnet nuget locals global-packages --list) -replace '^global-packages:\s*', ''
$extracted = Join-Path $cache 'devolutions.sspi' $Version
if (Test-Path $extracted) { Remove-Item $extracted -Recurse -Force }

Write-Host "Published $package"
