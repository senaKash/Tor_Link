param(
    [Parameter(Mandatory = $true)][string]$BuildDirectory,
    [Parameter(Mandatory = $true)][string]$NoticesDirectory,
    [string]$UcrtBin = 'C:\msys64\ucrt64\bin',
    [string]$OutputDirectory = 'dist'
)

$ErrorActionPreference = 'Stop'
$build = (Resolve-Path -LiteralPath $BuildDirectory).Path
$notices = (Resolve-Path -LiteralPath $NoticesDirectory).Path
$toolchain = (Resolve-Path -LiteralPath $UcrtBin).Path
$objdump = Join-Path $toolchain 'objdump.exe'
if (-not (Test-Path -LiteralPath $objdump -PathType Leaf)) {
    throw 'The selected UCRT toolchain is missing objdump.exe.'
}
if (-not (Get-ChildItem -LiteralPath $notices -File -Recurse | Select-Object -First 1)) {
    throw 'The notices directory must contain the release notices for the Qt and compiler runtime packages.'
}

$output = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($OutputDirectory)
$stage = Join-Path $output 'Tor_Link-portable'
$zip = "$stage.zip"
$hashFile = "$zip.sha256"
foreach ($path in @($stage, $zip, $hashFile)) {
    if (Test-Path -LiteralPath $path) {
        throw "Output path already exists: $path"
    }
}
New-Item -ItemType Directory -Path $stage | Out-Null
$originalPath = $env:Path
try {
    $env:Path = "$toolchain;$originalPath"
    cmake --install $build --config Release --prefix $stage
    if ($LASTEXITCODE -ne 0) {
        throw 'CMake installation failed.'
    }
} finally {
    $env:Path = $originalPath
}

$bin = Join-Path $stage 'bin'
foreach ($relativePath in @('Tor_Link.exe', 'tor-runtime/tor/tor.exe',
        'tor-runtime/tor/pluggable_transports/lyrebird.exe',
        'tor-runtime/tor/pluggable_transports/pt_config.json', 'tor-runtime/docs/tor.txt',
        'tor-runtime/docs/lyrebird.txt')) {
    if (-not (Test-Path -LiteralPath (Join-Path $bin $relativePath) -PathType Leaf)) {
        throw "Missing installed file: $relativePath"
    }
}
foreach ($component in @('Qt6Core.dll', 'Qt6Network.dll', 'qwindows.dll', 'qschannelbackend.dll')) {
    if (-not (Get-ChildItem -LiteralPath $stage -Filter $component -File -Recurse | Select-Object -First 1)) {
        throw "Missing deployed Qt component: $component"
    }
}

# Qt deployment can omit DLLs from MSYS2 packages other than Qt itself.
$pending = [Collections.Generic.Queue[string]]::new()
Get-ChildItem -LiteralPath $stage -File -Recurse |
    Where-Object Extension -In '.dll', '.exe' |
    ForEach-Object { $pending.Enqueue($_.FullName) }
while ($pending.Count -gt 0) {
    $binary = $pending.Dequeue()
    $imports = & $objdump -p $binary
    if ($LASTEXITCODE -ne 0) {
        throw "Cannot inspect PE imports: $binary"
    }
    foreach ($line in $imports) {
        if ($line -notmatch '^\s*DLL Name:\s*([a-zA-Z0-9._+-]+\.dll)\s*$') {
            continue
        }
        $dll = $Matches[1]
        if ($dll -match '^(api-ms-win-|ext-ms-win-)' -or
            (Test-Path -LiteralPath (Join-Path ([IO.Path]::GetDirectoryName($binary)) $dll) -PathType Leaf) -or
            (Test-Path -LiteralPath (Join-Path $bin $dll) -PathType Leaf)) {
            continue
        }
        $dependency = Join-Path $toolchain $dll
        if (Test-Path -LiteralPath $dependency -PathType Leaf) {
            $destination = Join-Path $bin $dll
            Copy-Item -LiteralPath $dependency -Destination $destination
            $pending.Enqueue($destination)
        } elseif (-not (Test-Path -LiteralPath (Join-Path ([Environment]::SystemDirectory) $dll) -PathType Leaf)) {
            throw "Missing runtime dependency $dll imported by $binary."
        }
    }
}

Copy-Item -LiteralPath $notices -Destination (Join-Path $stage 'third-party-notices') -Recurse
Compress-Archive -Path (Join-Path $stage '*') -DestinationPath $zip
$hash = (Get-FileHash -LiteralPath $zip -Algorithm SHA256).Hash.ToLowerInvariant()
"$hash  $([IO.Path]::GetFileName($zip))" | Set-Content -LiteralPath $hashFile -Encoding ascii
Write-Output $zip
