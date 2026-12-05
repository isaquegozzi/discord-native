# Read-only local input audit. Never invokes Cargo, rustup, compilers or the app.
# No downloads, installs, environment changes, account access or device access.
# Exit 0: enumerated inputs present ONLY; 1: missing/mismatched inputs;
# 2: inputs present but a known source integration blocker remains.
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string]$RustToolchainDir,
    [ValidateSet('x86_64-pc-windows-msvc')]
    [string]$Target = 'x86_64-pc-windows-msvc',
    [string]$DavePrefix = $env:DAVE_NATIVE_PREFIX
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$repoRoot = (Get-Item -LiteralPath $PSScriptRoot).Parent.Parent.FullName
$missing = [System.Collections.Generic.List[string]]::new()
$blockers = [System.Collections.Generic.List[string]]::new()

function Require-File([string]$Path, [string]$Label) {
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) {
        $missing.Add("Missing $Label : $Path")
    }
}

function Require-Tool([string]$Name, [string]$Label) {
    if (-not (Get-Command -Name $Name -CommandType Application -ErrorAction SilentlyContinue)) {
        $missing.Add("Missing $Label in the current developer shell: $Name")
    }
}

Write-Output 'LOCAL PREFLIGHT ONLY - no build/test/runtime validation is performed.'
if ($env:OS -ne 'Windows_NT') {
    Write-Output 'Windows host required for this native MSVC input audit. Nothing was built.'
    exit 1
}

# An explicit installed toolchain path avoids rustup proxies/automatic fetching.
# File presence does not establish Rust version; the local eframe requires >=1.95.
Require-File (Join-Path $RustToolchainDir 'bin\rustc.exe') 'local rustc'
Require-File (Join-Path $RustToolchainDir 'bin\cargo.exe') 'local Cargo'
$stdDir = Join-Path $RustToolchainDir "lib\rustlib\$Target\lib"
$std = @(Get-ChildItem -LiteralPath $stdDir -Filter 'libstd-*.rlib' -File -ErrorAction SilentlyContinue)
if ($std.Count -eq 0) { $missing.Add("Missing installed standard library for $Target") }

# The calling shell must already have the matching x64 MSVC/SDK environment.
$cxx = if ($env:DAVE_CXX) { $env:DAVE_CXX } elseif ($env:CXX) { $env:CXX } else { 'cl.exe' }
$ar = if ($env:DAVE_AR) { $env:DAVE_AR } elseif ($env:AR) { $env:AR } else { 'lib.exe' }
Require-Tool $cxx 'MSVC-compatible C++ compiler (DAVE_CXX, then CXX)'
Require-Tool $ar 'MSVC-compatible librarian (DAVE_AR, then AR)'
Require-Tool 'link.exe' 'MSVC linker (verify this is not another program named link.exe)'
if ([IO.Path]::GetFileName($cxx) -notin @('cl.exe', 'clang-cl.exe')) {
    $missing.Add('Select cl.exe or clang-cl.exe, without embedded command-line arguments.')
}
if ([IO.Path]::GetFileName($ar) -notin @('lib.exe', 'llvm-lib.exe')) {
    $missing.Add('Select lib.exe or llvm-lib.exe; GNU ar/.a is not accepted for this MSVC audit.')
}
if ($env:VSCMD_ARG_TGT_ARCH -ne 'x64') {
    $missing.Add('Use an already configured x64 MSVC developer shell (VSCMD_ARG_TGT_ARCH=x64).')
}
if (-not $env:INCLUDE -or -not $env:LIB) {
    $missing.Add('MSVC/Windows SDK INCLUDE and LIB search paths must already be configured.')
}
# Do not print environment flag values; only report incompatible selections.
foreach ($flags in @($env:RUSTFLAGS, $env:CARGO_ENCODED_RUSTFLAGS)) {
    if ($flags -match '\+crt-static') { $missing.Add('Rust crt-static conflicts with the /MD adapter.') }
}
foreach ($flags in @($env:CL, $env:_CL_)) {
    if ($flags -match '(?i)(^|\s)/M[TD]d?(\s|$)') {
        $missing.Add('Remove CRT overrides from CL/_CL_; the adapter explicitly selects release /MD.')
    }
}

if ([string]::IsNullOrWhiteSpace($DavePrefix)) {
    $DavePrefix = Join-Path $repoRoot 'native-deps\libdave'
}
if (-not [IO.Path]::IsPathRooted($DavePrefix)) {
    $DavePrefix = [IO.Path]::GetFullPath((Join-Path (Get-Location).Path $DavePrefix))
}
$revision = '8de72b1f8a2ac3c5a5270755bb8091a62e3c6169'
$revisionPath = Join-Path $DavePrefix 'DAVE_REVISION'
Require-File $revisionPath 'DAVE revision record'
if (Test-Path -LiteralPath $revisionPath -PathType Leaf) {
    if ((Get-Content -LiteralPath $revisionPath -Raw).Trim() -cne $revision) {
        $missing.Add('DAVE_REVISION differs from the pinned build.rs revision.')
    }
}

# Require the independent pending-exports extension, not an empty marker to flip
# a cfg. Compare source/patch identities, NOT the historical Linux archive hash:
# native Windows archives necessarily require their own build/hash evidence.
$pendingPath = Join-Path $DavePrefix 'DAVE_PENDING_EXPORTS.json'
$referencePath = Join-Path $repoRoot 'native-deps\libdave\DAVE_PENDING_EXPORTS.json'
Require-File $pendingPath 'independent pending-exports provenance'
Require-File $referencePath 'repository provenance reference'
if ((Test-Path -LiteralPath $pendingPath -PathType Leaf) -and
    (Test-Path -LiteralPath $referencePath -PathType Leaf)) {
    try {
        $pending = Get-Content -LiteralPath $pendingPath -Raw | ConvertFrom-Json
        $reference = Get-Content -LiteralPath $referencePath -Raw | ConvertFrom-Json
        foreach ($field in @('upstream_revision', 'extension_revision', 'patch_sha256', 'patched_session_sha256')) {
            if (-not $pending.$field -or $pending.$field -cne $reference.$field) {
                $missing.Add("Pending-exports provenance mismatch: $field")
            }
        }
    } catch {
        $missing.Add('Pending-exports provenance is unreadable, incomplete or invalid JSON.')
    }
}

foreach ($header in @('include\dave\dave.h', 'include\mlspp\mls\messages.h')) {
    Require-File (Join-Path $DavePrefix $header) 'native DAVE/MLS header'
}
foreach ($name in @('dave', 'mlspp', 'hpke', 'tls_syntax', 'bytes', 'crypto')) {
    $plain = Join-Path $DavePrefix "lib\$name.lib"
    $prefixed = Join-Path $DavePrefix "lib\lib$name.lib"
    if (-not ((Test-Path -LiteralPath $plain -PathType Leaf) -or
              (Test-Path -LiteralPath $prefixed -PathType Leaf))) {
        $missing.Add("Missing MSVC library: $name.lib or lib$name.lib in prefix/lib")
    }
}
foreach ($file in @('external_sender.h', 'external_sender.cpp', 'mls\parameters.h', 'mls\util.h', 'LICENSE')) {
    Require-File (Join-Path $repoRoot "native-egui\vendor\dave-fixture\$file") 'retained offline fixture'
}

# audiopus_sys 0.2.2 accepts a local library directory, otherwise uses CMake.
# This does not test that opus.lib is static, ABI-compatible or link-complete.
$opusDir = if ($env:LIBOPUS_LIB_DIR) { $env:LIBOPUS_LIB_DIR } else { $env:OPUS_LIB_DIR }
if ($opusDir) {
    Require-File (Join-Path $opusDir 'lib\opus.lib') 'local static Opus (audiopus_sys appends /lib)'
} else {
    Require-Tool 'cmake.exe' 'CMake for cached audiopus_sys/Opus sources'
    Write-Output 'Opus fallback also needs its complete local sources and a usable CMake generator.'
}

# Narrow checks for blockers confirmed in this tree; this is not a Rust/TOML
# parser or an exhaustive Windows audit. Read source only, never account data.
$captcha = Get-Content -LiteralPath (Join-Path $repoRoot 'native-egui\src\captcha.rs') -Raw
$lib = Get-Content -LiteralPath (Join-Path $repoRoot 'native-egui\src\lib.rs') -Raw
$hasUnixImport = $captcha -match '(?m)^use std::os::unix::process::CommandExt;'
$linuxGatedImport = $captcha -match '(?m)^#\[cfg\(target_os = "linux"\)\]\s*\r?\nuse std::os::unix::process::CommandExt;'
if ($hasUnixImport -and -not $linuxGatedImport -and $lib -match '(?m)^pub mod captcha;') {
    $blockers.Add('captcha.rs has a Unix-only import without the required Linux target guard.')
}
if ($captcha -match 'CaptchaHelperUnavailable' -and
    $captcha -match '#\[cfg\(not\(target_os = "linux"\)\)\]') {
    $blockers.Add('CAPTCHA helper is explicitly unavailable on Windows; manual verified login has not been ported.')
}
$vault = Get-Content -LiteralPath (Join-Path $repoRoot 'native-egui\src\session_vault.rs') -Raw
if ($vault -match '#\[cfg\(not\(any\(target_os = "linux"' -and
    $vault -match 'Err\(VaultError::Unavailable\)') {
    $blockers.Add('Windows credential storage returns Unavailable; native secure persistence is not implemented.')
} else {
    $blockers.Add('Windows credential storage backend has not been validated as a real secure store.')
}

Write-Output 'Manual evidence still required: Rust >=1.95; complete offline locked Cargo cache;'
Write-Output 'matching x64 MSVC static DAVE/MLS and release /MD CRT throughout (including crypto/Opus);'
Write-Output 'Windows archive hashes/build commands and real pending-export symbols; Windows SDK headers/libs;'
Write-Output 'crypto transitive libraries/runtime DLLs; remaining source/test/platform seams in WINDOWS_PORTABILITY_REPORT.md.'
Write-Output 'No NASM requirement or bundled NASM is inferred from the cached Opus CMake route.'
foreach ($item in $missing) { Write-Output "MISSING/INCOMPATIBLE: $item" }
foreach ($item in $blockers) { Write-Output "SOURCE INTEGRATION BLOCKER: $item" }
Write-Output 'BUILD NOT RUN. Windows compilation, linking, runtime and voice compatibility remain UNVERIFIED.'
if ($missing.Count -gt 0) { exit 1 }
if ($blockers.Count -gt 0) { exit 2 }
Write-Output 'Enumerated local inputs are present; this is not a passing build or a compatibility result.'
exit 0
