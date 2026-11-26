param(
    [string]$BuildRoot,
    [string]$BaseImage,
    [string]$OutputImage,
    [string]$Artifacts,
    [switch]$SkipBuild
)

$ErrorActionPreference = 'Stop'
$project = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..'))
$parent = Split-Path $project -Parent
if (!$BuildRoot) { $BuildRoot = Join-Path $parent 'skyward-build' }
if (!$BaseImage) { $BaseImage = Join-Path $parent 'os4\skyward-v0.10-native-rmx5010-16.0.7.201-test.img' }
if (!$OutputImage) { $OutputImage = Join-Path $parent 'os4\skyward-v0.15-native-rmx5010-16.0.7.201-test.img' }
if (!$Artifacts) { $Artifacts = Join-Path $BuildRoot 'native-rmx5010-20261126\v0.15' }

# Pin the tested native base. Its stock init, firmware modules, fonts and
# system-init are retained; no TWRP filesystem is extracted or overlaid.
$expected = '25c0e3f4758b2d1d2e2b60a0b5e7fcdd56fa15191c4cf9c8d626a9aef7f4ab8f'
if ((Get-FileHash -LiteralPath $BaseImage -Algorithm SHA256).Hash.ToLowerInvariant() -ne $expected) {
    throw 'BaseImage is not the verified v0.10 native image'
}
if (Test-Path -LiteralPath $OutputImage) { throw "Output already exists: $OutputImage" }
if ((Test-Path -LiteralPath $Artifacts) -and (Get-ChildItem -LiteralPath $Artifacts -Force | Select-Object -First 1)) {
    throw "Artifacts directory is not empty: $Artifacts"
}
$lz4 = Join-Path $BuildRoot 'native-rmx5010-20261120\lz4.exe'
if (!(Test-Path -LiteralPath $lz4)) { throw "Reference LZ4 tool is missing: $lz4" }

$env:RUSTUP_HOME = Join-Path $BuildRoot 'rustup'
$env:CARGO_HOME = Join-Path $BuildRoot 'cargo'
$env:ANDROID_NDK_HOME = Join-Path $BuildRoot 'android-ndk-r29'
$env:ANDROID_NDK_ROOT = $env:ANDROID_NDK_HOME
$env:PATH = (Join-Path $env:CARGO_HOME 'bin') + ';' + (Join-Path $BuildRoot 'mingw64\bin') + ';' + $env:PATH
$cargo = Join-Path $env:CARGO_HOME 'bin\cargo.exe'
Push-Location $project
try {
    if (!$SkipBuild) {
        & $cargo ndk -t arm64-v8a --platform 30 build --locked --offline --release -p skyward
        if ($LASTEXITCODE) { throw 'Android build failed' }
    }
    New-Item -ItemType Directory -Path $Artifacts -Force | Out-Null
    $binary = Join-Path $Artifacts 'skyward'
    $config = Join-Path $Artifacts 'device.toml'
    Copy-Item -LiteralPath (Join-Path $project 'target\aarch64-linux-android\release\skyward') -Destination $binary
    Copy-Item -LiteralPath (Join-Path $project 'devices\rmx5010.toml') -Destination $config
    $patches = @(
        @{ path = 'system/etc/init/skyward-mtp.rc'; source = (Join-Path $project 'crates\skyward-pack\src\mtp.rc'); mode = 420 },
        @{ path = 'system/etc/init/skyward-logd.rc'; source = (Join-Path $project 'crates\skyward-pack\src\logd.rc'); mode = 420 },
        @{ path = 'etc/task_profiles.json'; source = (Join-Path $project 'crates\skyward-pack\src\task_profiles.json'); mode = 420 },
        @{ path = 'etc/cgroups.json'; source = (Join-Path $project 'crates\skyward-pack\src\cgroups.json'); mode = 420 }
    )
    $manifest = Join-Path $Artifacts 'additions.json'
    [IO.File]::WriteAllText($manifest, ($patches | ConvertTo-Json -Depth 4), [Text.UTF8Encoding]::new($false))
    $report = Join-Path $Artifacts 'image-validation.json'
    & $cargo run --locked --offline --release --manifest-path (Join-Path $project 'tools\native-repack\Cargo.toml') `
        --target x86_64-pc-windows-gnu -- $BaseImage $binary $config $OutputImage $lz4 $report $manifest
    if ($LASTEXITCODE) { throw 'Image packing or validation failed' }
    Write-Output "Validated image: $OutputImage"
    Write-Output "Verification: $report"
} finally {
    Pop-Location
}
