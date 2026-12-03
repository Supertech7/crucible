# Build script: Debug build via CMake + Ninja, then ctest.
#
# Required tools: CMake, Ninja, and a C++20 compiler (g++). Each is
# resolved in this order: PATH first, then CLion's bundled toolchain
# under 'C:\Program Files\JetBrains\CLion*' (bin\cmake\win\x64\bin,
# bin\ninja\win\x64, bin\mingw\bin) — the fallback for machines with
# CLion but no standalone CMake/Ninja/MinGW install. ctest is taken
# from cmake's bin directory when present.
$ErrorActionPreference = 'Stop'

$root = Split-Path -Parent $MyInvocation.MyCommand.Path
$build = Join-Path $root 'build'

function Find-Tool {
    param(
        [string]$Command,
        [string]$Fallback
    )
    $found = Get-Command $Command -ErrorAction SilentlyContinue
    if ($found) { return $found.Source }
    if (Test-Path $Fallback) { return $Fallback }
    throw "Could not find $Command. Install it or adjust this script."
}

$clionRoot = $null
$clion = Get-ChildItem 'C:\Program Files\JetBrains' -Directory -Filter 'CLion*' -ErrorAction SilentlyContinue |
    Sort-Object Name -Descending |
    Select-Object -First 1
if ($clion) { $clionRoot = $clion.FullName }

$cmakeFallback = if ($clionRoot) { Join-Path $clionRoot 'bin\cmake\win\x64\bin\cmake.exe' } else { '' }
$ninjaFallback = if ($clionRoot) { Join-Path $clionRoot 'bin\ninja\win\x64\ninja.exe' } else { '' }
$gxxFallback = if ($clionRoot) { Join-Path $clionRoot 'bin\mingw\bin\g++.exe' } else { '' }

$cmake = Find-Tool -Command 'cmake' -Fallback $cmakeFallback
$ninja = Find-Tool -Command 'ninja' -Fallback $ninjaFallback
$gxx = Find-Tool -Command 'g++' -Fallback $gxxFallback

$ctest = Join-Path (Split-Path $cmake) 'ctest.exe'
if (-not (Test-Path $ctest)) {
    $ctest = Find-Tool -Command 'ctest' -Fallback ''
}

& $cmake -S $root -B $build -G Ninja `
    -DCMAKE_BUILD_TYPE=Debug `
    -DCMAKE_CXX_COMPILER="$gxx" `
    -DCMAKE_MAKE_PROGRAM="$ninja"
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

& $cmake --build $build
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

& $ctest --test-dir $build --output-on-failure
exit $LASTEXITCODE
