param([string]$Zig)
$ErrorActionPreference = 'Stop'
$root = $PSScriptRoot
$out = Join-Path $root 'build'
$obj = Join-Path $out 'obj'
$yara = Join-Path $root 'third_party\yara\libyara'
New-Item -ItemType Directory -Force $obj | Out-Null

if ($Zig) { $cmd = $Zig; $pre = @() } else { $cmd = 'python'; $pre = @('-m', 'ziglang') }

$csc = Join-Path $env:WINDIR 'Microsoft.NET\Framework64\v4.0.30319\csc.exe'
& $csc -nologo -unsafe -optimize+ -platform:anycpu32bitpreferred "-out:$obj\replaceparser.exe" "$root\replaceparser\*.cs"
if ($LASTEXITCODE) { throw 'Build of replaceparser failed.' }
$bytes = [IO.File]::ReadAllBytes("$obj\replaceparser.exe")
$hex = ($bytes | ForEach-Object { '0x{0:X2}' -f $_ }) -join ','
[IO.File]::WriteAllText("$obj\Replaceparser.h", "#pragma once`nconst unsigned char ReplaceParserHex[$($bytes.Length)] = {`n$hex`n};`n")

$sources = Get-ChildItem $yara -Filter *.c | Where-Object Name -ne 'exefiles_test.c'
$sources += Get-ChildItem "$yara\proc\windows.c", "$yara\tlshc\*.c"
foreach ($module in 'console', 'dex', 'dotnet', 'elf', 'hash', 'math', 'macho', 'pe', 'string', 'tests', 'time') {
    $sources += Get-ChildItem "$yara\modules\$module" -Filter *.c
}
$defines = '-D_CRT_SECURE_NO_WARNINGS', '-DHASH_MODULE', '-DDOTNET_MODULE', '-DHAVE_WINCRYPT_H', '-DUSE_WINDOWS_PROC', '-DYR_BUILDING_STATIC_LIB', '-DBUCKETS_128', '-DCHECKSUM_1B'
& $cmd @pre build-lib -target x86_64-windows-gnu -O ReleaseFast -lc --name yara "-femit-bin=$obj\yara.lib" `
    "-I$yara" "-I$yara\include" "-I$yara\modules" -cflags -w -fno-sanitize=undefined @defines -- $sources.FullName
if ($LASTEXITCODE) { throw 'Build of libyara failed.' }

& $cmd @pre c++ -target x86_64-windows-gnu -std=c++20 -O2 -s -w -static @defines "-I$obj" "-I$yara\include" `
    -o "$out\PathsParser.exe" "$root\main.cpp" "$root\Utils.cpp" "$root\rules.cpp" "$obj\yara.lib" `
    -lwintrust -lcrypt32 -ladvapi32 -lws2_32
if ($LASTEXITCODE) { throw 'Build failed.' }

Remove-Item $obj -Recurse -Force
Get-ChildItem $out -Filter *.pdb | Remove-Item
Get-FileHash "$out\PathsParser.exe" -Algorithm SHA256 | Format-List Path, Hash
