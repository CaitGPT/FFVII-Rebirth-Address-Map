param(
    [Parameter(Mandatory = $true)][string]$SteamExe,
    [Parameter(Mandatory = $true)][string]$EpicExe,
    # vcvars64.bat of a Visual Studio 2022 C++ toolset; found with vswhere when not given.
    [string]$VcVars = ''
)
# Builds the library with its offline test at idle priority and runs the test against both
# copies' exes (read from disk; no game process).
$ErrorActionPreference = 'Stop'
if (-not $VcVars) {
    $vswhere = Join-Path ${env:ProgramFiles(x86)} 'Microsoft Visual Studio\Installer\vswhere.exe'
    if (-not (Test-Path $vswhere)) { throw 'vswhere.exe not found: pass -VcVars <path to vcvars64.bat>' }
    $vs = & $vswhere -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath
    if (-not $vs) { throw 'No Visual Studio with the C++ x64 tools found: pass -VcVars <path to vcvars64.bat>' }
    $VcVars = Join-Path $vs 'VC\Auxiliary\Build\vcvars64.bat'
}
$lib = $PSScriptRoot
$out = Join-Path $lib 'build'
New-Item -ItemType Directory -Force $out | Out-Null
$exe = Join-Path $out 'map_test.exe'
$sources = "`"$lib\tests\map_test.cpp`" `"$lib\src\rebirth_addr.cpp`""
$cmd = "call `"$VcVars`" >nul && cl /nologo /std:c++17 /EHsc /W4 /WX /O2 /MD /DNOMINMAX /I`"$lib\include`" $sources /Fo`"$out\\`" /Fe`"$exe`""
$build = Start-Process -FilePath cmd.exe -ArgumentList '/c', $cmd -NoNewWindow -PassThru
$null = $build.Handle
try { $build.PriorityClass = 'Idle' } catch {}
$build.WaitForExit()
if ($build.ExitCode -ne 0) { throw "Build failed with exit code $($build.ExitCode)" }
& $exe $SteamExe $EpicExe
exit $LASTEXITCODE
