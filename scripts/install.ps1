# SpecBank Windows x64 release installer -- fail-closed SHA-256, inventory, ownership & rollback verified.
#
# Usage:
#   .\scripts\install.ps1 [-Version v0.2.0] [-Prefix "$env:LOCALAPPDATA\specbank"] [-AddToUserPath]
#
# Security guarantees:
#   - Requires zero Administrator privileges (installs into a dedicated user-owned prefix).
#   - Refuses non-empty directories that lack a valid `.specbank-install.json` ownership marker BEFORE downloading.
#   - Refuses upgrade collisions with any existing entry not owned by the previous marker BEFORE moving anything.
#   - Validates canonical local drive-root prefix, rejects parent ('..') segments, UNC/device namespaces,
#     and symlinks/junctions/reparse points across the entire ancestor chain.
#   - Downloads SHA256SUMS.txt (<= 64 KiB) and release archive (<= 128 MiB) over HTTPS (TLS 1.2+)
#     with monotonic per-asset wall-time deadlines, live stream byte caps, Desktop TLS restoration in finally,
#     and sanitized URL logs (scheme + host + path only; no query/fragment).
#   - Verifies SHA-256 digest fail-closed BEFORE opening or extracting the archive.
#     (Note: SHA256SUMS.txt comes from the same GitHub Release; for independent publisher provenance,
#     verify the release attestation with `gh attestation verify`.)
#   - Rejects Zip Slip, drive/ADS colons, absolute/UNC paths, symlinks, duplicate paths, missing inventory
#     files, entry-count bombs (> 512 entries), and decompression bombs (> 256 MiB total / > 128 MiB per file).
#   - Serializes concurrent installs with a per-prefix exclusive lock file (`.specbank-install.lock`),
#     bounds `--version` probes by wall time and stdout/stderr bytes before and after activation, writes a
#     recoverable `.specbank-install.txn` record around the swap, backs up prior owned entries, and performs
#     per-entry verified rollback if activation or post-activation `--version` fails. Preserves `<prefix>\state\`.

[CmdletBinding()]
param(
    [string]$Version = $env:SPECBANK_VERSION,
    [string]$Prefix = $env:SPECBANK_PREFIX,
    [Alias('AddToPath')]
    [switch]$AddToUserPath,
    [switch]$Help
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# Capture script-level parameter binding before entering functions (CT1-10)
$script:VersionWasBound = $PSBoundParameters.ContainsKey('Version')
$script:PrefixWasBound = $PSBoundParameters.ContainsKey('Prefix')

$script:RepoOwner = 'Vladimir-Human'
$script:RepoName = 'spec-bank'
$script:RepoUrl = "https://github.com/$($script:RepoOwner)/$($script:RepoName)"
$script:TargetTriple = 'x86_64-pc-windows-msvc'
# Strict HTTPS download & redirect host allowlist
$script:AllowedDownloadHosts = @(
    'github.com',
    'objects.githubusercontent.com',
    'release-assets.githubusercontent.com'
)

# Independent size, entry & timeout ceilings (I06, CT1-22, CT1-23)
$script:MaxChecksumsBytes = [int64](64 * 1024)             # 64 KiB
$script:MaxArchiveBytes = [int64](128 * 1024 * 1024)       # 128 MiB compressed
$script:MaxArchiveEntries = 512
$script:MaxMemberBytes = [int64](128 * 1024 * 1024)        # 128 MiB per entry
$script:MaxUncompressedBytes = [int64](256 * 1024 * 1024)  # 256 MiB cumulative
$script:MaxMarkerBytes = [int64](16 * 1024)                # 16 KiB ownership marker
$script:MaxTxnDiagnosticBytes = 4096                       # 4 KiB bounded .specbank-install.txn excerpt read
$script:MaxVersionOutputBytes = 4096                       # 4 KiB per probe stream
$script:VersionProbeTimeoutMs = 15000                      # 15s wall deadline for --version probes
$script:MaxDownloadTotalMs = 300000                        # 5m monotonic wall deadline per asset
$script:MaxLatestResolveTotalMs = 30000                    # 30s deadline for latest-release HEAD

$script:MarkerFileName = '.specbank-install.json'
$script:LockFileName = '.specbank-install.lock'
$script:TxnFileName = '.specbank-install.txn'

# Strict GitHub release-tag grammar: SemVer vMAJOR.MINOR.PATCH[-PRERELEASE] (no leading zeroes, no +build) (I10)
$script:StrictTagRegex = '^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-(0|[1-9][0-9]*|[0-9]*[A-Za-z-][0-9A-Za-z-]*)(\.(0|[1-9][0-9]*|[0-9]*[A-Za-z-][0-9A-Za-z-]*))*)?$'

$script:ManagedEntries = @(
    'bin',
    'lib',
    'include',
    'sdk',
    'pilots',
    'fixtures',
    'LICENSE',
    'THIRD_PARTY_NOTICES.md',
    'README.md'
)

# Supported schemaVersion=1 managed top-level inventory (CT1-04)
$script:SupportedV1ManagedEntries = @(
    'bin',
    'lib',
    'include',
    'sdk',
    'pilots',
    'fixtures',
    'LICENSE',
    'THIRD_PARTY_NOTICES.md',
    'README.md'
)

# Full required release payload inventory matching .github/workflows/release.yml (I03)
$script:RequiredPayloadFiles = @(
    'bin/specbank.exe',
    'lib/specbank_ffi.dll',
    'lib/specbank_ffi.dll.lib',
    'include/specbank_embed.h',
    'include/slot_abi.h',
    'sdk/python/specbank/__init__.py',
    'sdk/python/specbank/client.py',
    'sdk/python/specbank/_ffi.py',
    'sdk/python/specbank/_wire.py',
    'sdk/python/pyproject.toml',
    'sdk/node/specbank.mjs',
    'sdk/node/package.json',
    'pilots/ru-price-normalizer/spec.json',
    'pilots/ru-text-hygiene/spec.json',
    'pilots/swm-frame-codec/spec.json',
    'fixtures/evil/mem_grow.wat',
    'LICENSE',
    'THIRD_PARTY_NOTICES.md',
    'README.md'
)

$script:OriginalSecurityProtocol = $null
$script:SecurityProtocolChanged = $false
$script:PostCommitCleanupWarnings = New-Object System.Collections.Generic.List[string]
$script:LastInstallExitCode = 0

function Show-Usage {
    @'
SpecBank release installer (Windows x86_64)

Usage:
  install.ps1 [OPTIONS]

Options:
  -Version <tag>    Release tag to install (e.g. v0.2.0). Defaults to latest GitHub release.
  -Prefix <dir>     Dedicated installation directory (default: %LOCALAPPDATA%\specbank).
  -AddToUserPath    Opt-in: append <Prefix>\bin to the current user's PATH environment variable.
                    (Alias: -AddToPath)
  -Help             Show this help message and exit.

Environment overrides (CLI parameters take precedence):
  SPECBANK_VERSION  Same as -Version
  SPECBANK_PREFIX   Same as -Prefix
'@ | Write-Output
}

function Write-Info {
    param([string]$Message)
    Write-Output "specbank-install: $Message"
}

function Write-WarnLine {
    param([string]$Message)
    Write-Warning "specbank-install: $Message"
}

function Fail {
    param([string]$Message)
    throw "specbank-install: $Message"
}

function Format-SanitizedUrl {
    param([string]$Url)
    if ([string]::IsNullOrWhiteSpace($Url)) {
        return '<empty-url>'
    }
    try {
        $uri = [System.Uri]$Url
        if ($uri.IsAbsoluteUri) {
            $portPart = if ($uri.IsDefaultPort) { '' } else { ":$($uri.Port)" }
            return "$($uri.Scheme)://$($uri.Host)$portPart$($uri.AbsolutePath)"
        }
    } catch {
        # Fallback to string stripping below
    }
    $clean = $Url
    $cut = $clean.IndexOfAny([char[]]@('?', '#'))
    if ($cut -ge 0) {
        $clean = $clean.Substring(0, $cut)
    }
    if ($clean -match '^([A-Za-z][A-Za-z0-9+.-]*://)[^/@]+@(.+)$') {
        $clean = $Matches[1] + $Matches[2]
    }
    return $clean
}

# Escapes both ASCII apostrophes and Unicode typographic single quotes (U+2018..U+201B) via PowerShell's codegen helper (CT1-20)
function Format-PsSingleQuoted {
    param([string]$Value)
    $escaped = [System.Management.Automation.Language.CodeGeneration]::EscapeSingleQuotedStringContent($Value)
    return "'" + $escaped + "'"
}

function Enable-Tls12 {
    if ($PSVersionTable.PSEdition -eq 'Desktop') {
        $script:OriginalSecurityProtocol = [System.Net.ServicePointManager]::SecurityProtocol
        $protocol = [System.Net.SecurityProtocolType]::Tls12
        if ([System.Enum]::GetNames([System.Net.SecurityProtocolType]) -contains 'Tls13') {
            $protocol = $protocol -bor [System.Net.SecurityProtocolType]::Tls13
        }
        try {
            [System.Net.ServicePointManager]::SecurityProtocol = $protocol
            $script:SecurityProtocolChanged = $true
        } catch {
            [System.Net.ServicePointManager]::SecurityProtocol = [System.Net.SecurityProtocolType]::Tls12
            $script:SecurityProtocolChanged = $true
        }
    }
}

function Restore-TlsSettings {
    if ($script:SecurityProtocolChanged -and $null -ne $script:OriginalSecurityProtocol) {
        try {
            [System.Net.ServicePointManager]::SecurityProtocol = $script:OriginalSecurityProtocol
        } finally {
            $script:SecurityProtocolChanged = $false
            $script:OriginalSecurityProtocol = $null
        }
    }
}

function Assert-WindowsX64 {
    $isWin = ($env:OS -eq 'Windows_NT')
    if (-not $isWin) {
        Fail "install.ps1 targets Windows x86_64; on Linux use scripts/install.sh."
    }
    $arch = ''
    try {
        $arch = [System.Runtime.InteropServices.RuntimeInformation]::OSArchitecture.ToString()
    } catch {
        if ([Environment]::Is64BitOperatingSystem -and $env:PROCESSOR_ARCHITECTURE -eq 'AMD64') {
            $arch = 'X64'
        } else {
            $arch = [string]$env:PROCESSOR_ARCHITECTURE
        }
    }
    if ($arch -ne 'X64') {
        Fail "unsupported Windows architecture '$arch': prebuilt Windows archives currently target $($script:TargetTriple). Build from source with 'cargo build --release --workspace --locked'."
    }
}

function Resolve-NormalizedTag {
    param([string]$RawTag)
    if ([string]::IsNullOrWhiteSpace($RawTag)) {
        Fail 'release version tag cannot be empty.'
    }
    if ($RawTag -match '[\x00-\x1F]') {
        Fail 'release version tag cannot contain control or newline characters.'
    }
    if ($RawTag -ne $RawTag.Trim()) {
        Fail "release version tag '$RawTag' cannot contain leading or trailing whitespace."
    }
    $candidate = $RawTag
    if (-not $candidate.StartsWith('v', [System.StringComparison]::Ordinal)) {
        $candidate = 'v' + $candidate
    }
    if ($candidate -cnotmatch $script:StrictTagRegex) {
        Fail "invalid release tag '$candidate' (expected strict SemVer tag vMAJOR.MINOR.PATCH[-PRERELEASE], e.g. v0.2.0; no leading zeroes or +build)."
    }
    return $candidate
}

function Resolve-LatestTag {
    $latestUrl = "$($script:RepoUrl)/releases/latest"
    $budgetMs = [int64]$script:MaxLatestResolveTotalMs
    $sw = [System.Diagnostics.Stopwatch]::StartNew()

    $req = [System.Net.HttpWebRequest]::Create($latestUrl)
    $req.Method = 'HEAD'
    $req.AllowAutoRedirect = $false
    $req.Timeout = [int][Math]::Min(15000L, $budgetMs)
    $req.ReadWriteTimeout = [int]$budgetMs
    $req.UserAgent = 'specbank-installer/0.2.0'

    $resp = $null
    try {
        $respTask = $req.GetResponseAsync()
        $remainingMs = [int][Math]::Max(1L, $budgetMs - $sw.ElapsedMilliseconds)
        try {
            if (-not $respTask.Wait($remainingMs)) {
                $req.Abort()
                Fail "timed out after ${budgetMs}ms resolving latest release from $(Format-SanitizedUrl $latestUrl)."
            }
            $resp = $respTask.GetAwaiter().GetResult()
        } catch [System.AggregateException] {
            $inner = $_.Exception.InnerException
            if ($inner -is [System.Net.WebException] -and $null -ne $inner.Response) {
                $resp = $inner.Response
            } else {
                $statusDetail = if ($inner -is [System.Net.WebException]) { $inner.Status } else { $inner.Message }
                Fail "failed to resolve latest release from $(Format-SanitizedUrl $latestUrl) (status: $statusDetail)."
            }
        } catch [System.Net.WebException] {
            if ($null -ne $_.Exception.Response) {
                $resp = $_.Exception.Response
            } else {
                Fail "failed to resolve latest release from $(Format-SanitizedUrl $latestUrl) (status: $($_.Exception.Status))."
            }
        }
        $statusCode = [int]$resp.StatusCode
        if ($statusCode -lt 300 -or $statusCode -ge 400) {
            Fail "unexpected HTTP $statusCode while resolving $(Format-SanitizedUrl $latestUrl) (pass -Version v0.2.0 explicitly)."
        }
        $location = $resp.Headers['Location']
        if ([string]::IsNullOrWhiteSpace($location)) {
            Fail "missing redirect Location header from $(Format-SanitizedUrl $latestUrl)."
        }
        $resolvedUri = [System.Uri]::new([System.Uri]$latestUrl, $location).AbsoluteUri
        $expectedPrefix = "$($script:RepoUrl)/releases/tag/"
        if (-not $resolvedUri.StartsWith($expectedPrefix, [System.StringComparison]::Ordinal)) {
            Fail "unexpected redirect target while resolving latest release: $(Format-SanitizedUrl $resolvedUri)"
        }
        $tagPart = $resolvedUri.Substring($expectedPrefix.Length)
        $qIdx = $tagPart.IndexOfAny([char[]]@('?', '#'))
        if ($qIdx -ge 0) {
            $tagPart = $tagPart.Substring(0, $qIdx)
        }
        $tagPart = $tagPart.TrimEnd('/')
        return (Resolve-NormalizedTag -RawTag $tagPart)
    } finally {
        if ($null -ne $resp) {
            $resp.Dispose()
        }
    }
}

# Non-following filesystem entry probe: catches regular entries, junctions, live symlinks,
# AND dangling symlinks/reparse points where Test-Path returns $false on Windows.
function Get-PathAttributesOrNull {
    param([string]$LiteralPath)
    if ([string]::IsNullOrWhiteSpace($LiteralPath)) {
        return $null
    }
    try {
        return [System.IO.File]::GetAttributes($LiteralPath)
    } catch [System.IO.FileNotFoundException], [System.IO.DirectoryNotFoundException] {
        $item = Get-Item -LiteralPath $LiteralPath -Force -ErrorAction SilentlyContinue
        if ($null -ne $item) {
            return $item.Attributes
        }
        return $null
    }
}

function Test-PathOrLinkExists {
    param([string]$LiteralPath)
    if ([string]::IsNullOrWhiteSpace($LiteralPath)) {
        return $false
    }
    try {
        $attrs = Get-PathAttributesOrNull -LiteralPath $LiteralPath
        return ($null -ne $attrs)
    } catch {
        # Fail closed when entry attributes cannot be read (e.g. ACL/IO error)
        return $true
    }
}

# Iteratively walks an existing file or directory tree without following reparse points and
# refuses any top-level or nested symlink/junction/reparse point (including dangling links).
# Prevents Windows PowerShell 5.1 Remove-Item -Recurse -Force from traversing nested junctions.
function Assert-TreeReparseFree {
    param(
        [string]$LiteralPath,
        [string]$Context = 'install prefix'
    )
    if (-not (Test-PathOrLinkExists -LiteralPath $LiteralPath)) {
        return
    }
    $rootAttrs = Get-PathAttributesOrNull -LiteralPath $LiteralPath
    if ($null -eq $rootAttrs) {
        Fail "failed to inspect attributes of '$LiteralPath' inside $Context."
    }
    if (($rootAttrs -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
        Fail "refusing symlink/junction/reparse point inside ${Context}: '$LiteralPath'."
    }
    if (($rootAttrs -band [System.IO.FileAttributes]::Directory) -eq 0) {
        return
    }

    $stack = New-Object System.Collections.Generic.Stack[string]
    $stack.Push($LiteralPath)
    while ($stack.Count -gt 0) {
        $dir = $stack.Pop()
        $children = [System.IO.Directory]::GetFileSystemEntries($dir)
        foreach ($child in $children) {
            $childAttrs = Get-PathAttributesOrNull -LiteralPath $child
            if ($null -eq $childAttrs) {
                Fail "failed to inspect attributes of nested entry '$child' inside $Context."
            }
            if (($childAttrs -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
                Fail "refusing nested symlink/junction/reparse point inside ${Context}: '$child'."
            }
            if (($childAttrs -band [System.IO.FileAttributes]::Directory) -ne 0) {
                $stack.Push($child)
            }
        }
    }
}

function Assert-PrefixAncestorsSafe {
    param([string]$NormalizedPrefix)
    $root = [System.IO.Path]::GetPathRoot($NormalizedPrefix)
    if ([string]::IsNullOrWhiteSpace($root) -or $root -notmatch '^[A-Za-z]:\\$') {
        Fail "cannot determine supported local drive root for -Prefix '$NormalizedPrefix'."
    }
    $rel = $NormalizedPrefix.Substring($root.Length).TrimStart('\', '/')
    $segments = @()
    if (-not [string]::IsNullOrEmpty($rel)) {
        $segments = @($rel.Split([char[]]@('\', '/'), [System.StringSplitOptions]::RemoveEmptyEntries))
    }

    $current = $root
    for ($i = 0; $i -lt $segments.Count; $i++) {
        $current = Join-Path $current $segments[$i]
        $isLeaf = ($i -eq ($segments.Count - 1))
        $attrs = Get-PathAttributesOrNull -LiteralPath $current
        if ($null -ne $attrs) {
            if (($attrs -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
                Fail "refusing symlink/junction/reparse point in -Prefix path: '$current'."
            }
            if (($attrs -band [System.IO.FileAttributes]::Directory) -eq 0) {
                if ($isLeaf) {
                    Fail "-Prefix exists and is not a directory: '$current'."
                } else {
                    Fail "parent path component is not a directory: '$current'."
                }
            }
        }
    }
}

function Resolve-SafePrefix {
    param(
        [AllowNull()]
        [AllowEmptyString()]
        [string]$RawPrefix,
        [bool]$ExplicitlyBound = $false
    )

    # Check control characters on the ORIGINAL untrimmed value BEFORE any trimming or defaulting (CT1-32)
    if ($null -ne $RawPrefix -and $RawPrefix -match '[\x00-\x1F]') {
        Fail 'refusing -Prefix containing control or newline characters.'
    }

    if ($ExplicitlyBound) {
        if ([string]::IsNullOrWhiteSpace($RawPrefix)) {
            Fail '-Prefix was explicitly provided as empty/whitespace; omit -Prefix to use the default %LOCALAPPDATA%\specbank.'
        }
    } elseif ($null -ne $RawPrefix -and $RawPrefix.Length -gt 0) {
        if ([string]::IsNullOrWhiteSpace($RawPrefix)) {
            Fail 'SPECBANK_PREFIX is whitespace-only; unset it or pass a valid -Prefix.'
        }
    } else {
        if ([string]::IsNullOrWhiteSpace($env:LOCALAPPDATA)) {
            Fail 'LOCALAPPDATA is unset; pass -Prefix <dir> explicitly.'
        }
        if ($env:LOCALAPPDATA -match '[\x00-\x1F]') {
            Fail 'LOCALAPPDATA contains control or newline characters; pass -Prefix <dir> explicitly.'
        }
        $RawPrefix = Join-Path $env:LOCALAPPDATA 'specbank'
    }

    # Refuse leading/trailing whitespace instead of silently redirecting installation (CT1-32)
    if ($RawPrefix -ne $RawPrefix.Trim()) {
        Fail "refusing -Prefix with leading or trailing whitespace: '$RawPrefix'."
    }
    if ($RawPrefix -match '^(\\\\|//)') {
        Fail "refusing UNC or device path as -Prefix: '$RawPrefix'; supply a local absolute path like C:\Users\...\specbank."
    }

    # Reject parent ('..') and Win32 lossy trailing-dot/space segments BEFORE GetFullPath collapses them
    $segmentPart = $RawPrefix
    if ($segmentPart -match '^[A-Za-z]:[\\/](.*)$') {
        $segmentPart = $Matches[1]
    } elseif ($segmentPart -match '^[A-Za-z]:') {
        Fail "refusing ambiguous drive-relative -Prefix '$RawPrefix'; pass an absolute path like C:\... or a standard relative path."
    }
    foreach ($seg in $segmentPart.Split([char[]]@('\', '/'), [System.StringSplitOptions]::RemoveEmptyEntries)) {
        if ($seg -eq '..') {
            Fail "refusing parent-directory segment ('..') in -Prefix '$RawPrefix'; pass a direct path without '..'."
        }
        if ($seg -ne $seg.TrimEnd('.', ' ')) {
            Fail "refusing -Prefix segment with trailing dot or space ('$seg') to avoid lossy Win32 path normalization."
        }
        if ($seg -imatch '^(CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])(\.|$)') {
            Fail "refusing Win32 reserved device name segment ('$seg') in -Prefix '$RawPrefix'."
        }
    }

    # Resolve relative paths against $PWD.ProviderPath, NOT [IO.Path]::GetFullPath alone (I04)
    if ($RawPrefix -match '^[A-Za-z]:[\\/]') {
        $full = [System.IO.Path]::GetFullPath($RawPrefix)
    } elseif ($RawPrefix.StartsWith('\') -or $RawPrefix.StartsWith('/')) {
        if ($PWD.Provider.Name -ne 'FileSystem') {
            Fail 'current PowerShell location is not a FileSystem path; pass a local absolute -Prefix like C:\Users\...\specbank.'
        }
        $pwdPath = $PWD.ProviderPath
        if ($pwdPath -match '[\x00-\x1F]') {
            Fail 'current working directory contains control characters; pass a local absolute -Prefix.'
        }
        $driveRoot = [System.IO.Path]::GetPathRoot($pwdPath)
        if ([string]::IsNullOrWhiteSpace($driveRoot) -or $driveRoot -notmatch '^[A-Za-z]:\\$') {
            Fail "current working directory root '$driveRoot' is not a local drive root (UNC/network/device paths are unsupported); pass a local absolute -Prefix like C:\Users\...\specbank."
        }
        $full = [System.IO.Path]::GetFullPath((Join-Path $driveRoot $RawPrefix.TrimStart('\', '/')))
    } else {
        if ($PWD.Provider.Name -ne 'FileSystem') {
            Fail 'current PowerShell location is not a FileSystem path; pass a local absolute -Prefix like C:\Users\...\specbank.'
        }
        $pwdPath = $PWD.ProviderPath
        if ($pwdPath -match '[\x00-\x1F]') {
            Fail 'current working directory contains control characters; pass a local absolute -Prefix.'
        }
        $full = [System.IO.Path]::GetFullPath((Join-Path $pwdPath $RawPrefix))
    }

    # Post-resolution local drive-root grammar check (closes UNC/network relative resolution) (CT1-07)
    if ($full.StartsWith('\\') -or $full.StartsWith('//') -or $full -notmatch '^[A-Za-z]:\\') {
        Fail "refusing unsupported resolved -Prefix '$full' (UNC, network, or device namespace); supply a local absolute -Prefix like C:\Users\...\specbank."
    }
    $pathRoot = [System.IO.Path]::GetPathRoot($full)
    if ([string]::IsNullOrWhiteSpace($pathRoot) -or $pathRoot -notmatch '^[A-Za-z]:\\$') {
        Fail "refusing unsupported resolved -Prefix root '$pathRoot'; supply a local absolute -Prefix like C:\Users\...\specbank."
    }

    $trimmed = $full.TrimEnd('\', '/')
    $root = $pathRoot.TrimEnd('\', '/')
    if ([string]::IsNullOrWhiteSpace($trimmed) -or $trimmed.Equals($root, [System.StringComparison]::OrdinalIgnoreCase)) {
        Fail "refusing unsafe root -Prefix '$full'."
    }

    $forbiddenExact = New-Object System.Collections.Generic.List[string]
    $envCandidates = @(
        $env:USERPROFILE,
        $env:LOCALAPPDATA,
        $env:APPDATA,
        $env:SystemRoot,
        $env:ProgramFiles,
        ${env:ProgramFiles(x86)},
        $env:ProgramData,
        $env:PUBLIC,
        $env:TEMP,
        $env:TMP,
        ([System.IO.Path]::GetTempPath())
    )
    foreach ($envDir in $envCandidates) {
        if (-not [string]::IsNullOrWhiteSpace($envDir)) {
            try {
                $normBad = [System.IO.Path]::GetFullPath($envDir).TrimEnd('\', '/')
                $forbiddenExact.Add($normBad) | Out-Null
            } catch {
                # Ignore malformed env var
            }
        }
    }
    foreach ($bad in $forbiddenExact) {
        if ($trimmed.Equals($bad, [System.StringComparison]::OrdinalIgnoreCase)) {
            Fail "refusing -Prefix equal to system/profile/temp root directory '$full'; choose a dedicated empty subdirectory (e.g. %LOCALAPPDATA%\specbank)."
        }
    }
    if (-not [string]::IsNullOrWhiteSpace($env:SystemRoot)) {
        $sysRoot = [System.IO.Path]::GetFullPath($env:SystemRoot).TrimEnd('\', '/')
        if ($trimmed.StartsWith($sysRoot + '\', [System.StringComparison]::OrdinalIgnoreCase)) {
            Fail "refusing -Prefix inside Windows system directory '$full'."
        }
    }

    Assert-PrefixAncestorsSafe -NormalizedPrefix $trimmed
    return $trimmed
}

# Strict RFC-8259 flat-object JSON parser for the ownership marker (CT1-04).
# Rejects duplicate keys, unknown keys, comments, trailing commas, non-object roots,
# non-integer schemaVersion (e.g. "1", 1.0, true), scalar managedEntries, and non-string elements
# identically across Windows PowerShell 5.1 and PowerShell 7+.
function ConvertFrom-StrictMarkerJson {
    param([string]$Text)
    if ([string]::IsNullOrEmpty($Text)) { return $null }

    $len = $Text.Length
    $state = @{ Pos = 0 }

    $skipWs = {
        while ($state.Pos -lt $len) {
            $ch = $Text[$state.Pos]
            if ($ch -eq ' ' -or $ch -eq "`t" -or $ch -eq "`r" -or $ch -eq "`n") {
                $state.Pos++
            } else {
                break
            }
        }
    }

    $readString = {
        if ($state.Pos -ge $len -or $Text[$state.Pos] -ne '"') { return $null }
        $state.Pos++
        $sb = New-Object System.Text.StringBuilder
        while ($state.Pos -lt $len) {
            $ch = $Text[$state.Pos]
            $state.Pos++
            if ($ch -eq '"') {
                return $sb.ToString()
            }
            if ($ch -eq '\') {
                if ($state.Pos -ge $len) { return $null }
                $esc = $Text[$state.Pos]
                $state.Pos++
                switch ($esc) {
                    '"'  { [void]$sb.Append('"') }
                    '\'  { [void]$sb.Append('\') }
                    '/'  { [void]$sb.Append('/') }
                    'b'  { [void]$sb.Append([char]0x08) }
                    'f'  { [void]$sb.Append([char]0x0C) }
                    'n'  { [void]$sb.Append([char]0x0A) }
                    'r'  { [void]$sb.Append([char]0x0D) }
                    't'  { [void]$sb.Append([char]0x09) }
                    'u'  {
                        if (($state.Pos + 4) -gt $len) { return $null }
                        $hex = $Text.Substring($state.Pos, 4)
                        if ($hex -notmatch '^[0-9A-Fa-f]{4}$') { return $null }
                        $state.Pos += 4
                        $code = [Convert]::ToInt32($hex, 16)
                        if ($code -lt 32 -or $code -gt 126) { return $null }
                        [void]$sb.Append([char]$code)
                    }
                    default { return $null }
                }
            } else {
                if ([int][char]$ch -lt 32) { return $null }
                [void]$sb.Append($ch)
            }
        }
        return $null
    }

    $readExactInt = {
        $start = $state.Pos
        if ($state.Pos -lt $len -and $Text[$state.Pos] -eq '-') {
            $state.Pos++
        }
        while ($state.Pos -lt $len) {
            $ch = $Text[$state.Pos]
            if ($ch -ge '0' -and $ch -le '9') {
                $state.Pos++
            } else {
                break
            }
        }
        $tok = $Text.Substring($start, $state.Pos - $start)
        if ($tok -cnotmatch '^-?(0|[1-9][0-9]*)$') { return $null }
        if ($state.Pos -lt $len) {
            $next = $Text[$state.Pos]
            if ($next -ne ' ' -and $next -ne "`t" -and $next -ne "`r" -and $next -ne "`n" -and
                $next -ne ',' -and $next -ne '}' -and $next -ne ']') {
                return $null
            }
        }
        $parsed = [int64]0
        if (-not [int64]::TryParse($tok, [System.Globalization.NumberStyles]::Integer, [System.Globalization.CultureInfo]::InvariantCulture, [ref]$parsed)) {
            return $null
        }
        return $parsed
    }

    & $skipWs
    if ($state.Pos -ge $len -or $Text[$state.Pos] -ne '{') { return $null }
    $state.Pos++
    & $skipWs
    if ($state.Pos -ge $len -or $Text[$state.Pos] -eq '}') { return $null }

    $result = @{}
    $seenKeys = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::Ordinal)

    while ($true) {
        & $skipWs
        $key = & $readString
        if ($null -eq $key) { return $null }
        if (-not $seenKeys.Add($key)) { return $null }

        & $skipWs
        if ($state.Pos -ge $len -or $Text[$state.Pos] -ne ':') { return $null }
        $state.Pos++
        & $skipWs

        if ($key -ceq 'managedBy' -or $key -ceq 'version' -or $key -ceq 'triple') {
            $val = & $readString
            if ($null -eq $val) { return $null }
            $result[$key] = $val
        } elseif ($key -ceq 'schemaVersion') {
            $intVal = & $readExactInt
            if ($null -eq $intVal) { return $null }
            $result[$key] = $intVal
        } elseif ($key -ceq 'managedEntries') {
            if ($state.Pos -ge $len -or $Text[$state.Pos] -ne '[') { return $null }
            $state.Pos++
            & $skipWs
            if ($state.Pos -ge $len -or $Text[$state.Pos] -eq ']') { return $null }
            $entryList = New-Object System.Collections.Generic.List[string]
            while ($true) {
                & $skipWs
                $ev = & $readString
                if ($null -eq $ev) { return $null }
                $entryList.Add($ev) | Out-Null
                if ($entryList.Count -gt 64) { return $null }
                & $skipWs
                if ($state.Pos -ge $len) { return $null }
                $sep = $Text[$state.Pos]
                if ($sep -eq ',') {
                    $state.Pos++
                    continue
                } elseif ($sep -eq ']') {
                    $state.Pos++
                    break
                } else {
                    return $null
                }
            }
            $result[$key] = $entryList.ToArray()
        } else {
            # Reject unknown keys for strict schema v1 contract
            return $null
        }

        & $skipWs
        if ($state.Pos -ge $len) { return $null }
        $objSep = $Text[$state.Pos]
        if ($objSep -eq ',') {
            $state.Pos++
            continue
        } elseif ($objSep -eq '}') {
            $state.Pos++
            break
        } else {
            return $null
        }
    }

    & $skipWs
    if ($state.Pos -lt $len) { return $null }

    foreach ($reqKey in @('managedBy', 'schemaVersion', 'version', 'triple', 'managedEntries')) {
        if (-not $seenKeys.Contains($reqKey)) { return $null }
    }

    return [pscustomobject]@{
        managedBy      = [string]$result['managedBy']
        schemaVersion  = [int64]$result['schemaVersion']
        version        = [string]$result['version']
        triple         = [string]$result['triple']
        managedEntries = [string[]]$result['managedEntries']
    }
}

function Read-OwnershipMarker {
    param([string]$MarkerPath)
    $markerAttrs = $null
    try {
        $markerAttrs = Get-PathAttributesOrNull -LiteralPath $MarkerPath
    } catch {
        return $null
    }
    if ($null -eq $markerAttrs) {
        return $null
    }
    if (($markerAttrs -band [System.IO.FileAttributes]::ReparsePoint) -ne 0 -or
        ($markerAttrs -band [System.IO.FileAttributes]::Directory) -ne 0) {
        return $null
    }
    $item = Get-Item -LiteralPath $MarkerPath -Force
    if ($item.PSIsContainer -or $item.Length -le 0 -or $item.Length -gt $script:MaxMarkerBytes) {
        return $null
    }
    try {
        $bytes = [System.IO.File]::ReadAllBytes($MarkerPath)
        if ($bytes.Length -le 0 -or $bytes.Length -gt $script:MaxMarkerBytes) { return $null }
        foreach ($b in $bytes) {
            if ($b -eq 0) { return $null }
        }
        $utf8Strict = [System.Text.UTF8Encoding]::new($false, $true)
        $raw = $utf8Strict.GetString($bytes)
    } catch {
        return $null
    }

    $obj = ConvertFrom-StrictMarkerJson -Text $raw
    if ($null -eq $obj) { return $null }

    if ($obj.managedBy -cne 'specbank') { return $null }
    if ($obj.schemaVersion -ne 1L) { return $null }
    if ($obj.version -match '[\x00-\x1F]' -or $obj.version -cnotmatch $script:StrictTagRegex) { return $null }
    if ($obj.triple -cne $script:TargetTriple) { return $null }
    if ($null -eq $obj.managedEntries -or $obj.managedEntries.Length -eq 0) { return $null }

    $supportedV1 = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::Ordinal)
    foreach ($s in $script:SupportedV1ManagedEntries) {
        $supportedV1.Add($s) | Out-Null
    }
    $seenNames = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)

    foreach ($e in $obj.managedEntries) {
        if (-not ($e -is [string])) { return $null }
        if ([string]::IsNullOrWhiteSpace($e) -or $e -match '[\x00-\x1F]' -or
            $e -eq '.' -or $e -eq '..' -or
            $e.Contains('/') -or $e.Contains('\') -or $e.Contains(':') -or
            $e.Equals('state', [System.StringComparison]::OrdinalIgnoreCase) -or
            $e.Equals($script:MarkerFileName, [System.StringComparison]::OrdinalIgnoreCase) -or
            $e.Equals($script:LockFileName, [System.StringComparison]::OrdinalIgnoreCase) -or
            $e.Equals($script:TxnFileName, [System.StringComparison]::OrdinalIgnoreCase)) {
            return $null
        }
        if (-not $supportedV1.Contains($e)) {
            return $null
        }
        # Reject duplicates under Windows case-insensitive destination comparer (CT1-04)
        if (-not $seenNames.Add($e)) {
            return $null
        }
    }
    return $obj
}

# Distinguishes actual lock/sharing contention (ERROR_SHARING_VIOLATION / ERROR_LOCK_VIOLATION)
# from unrelated OS I/O errors such as disk failure or write protection (CT1-25).
function Test-IsSharingOrLockViolation {
    param([System.Exception]$Exception)
    if ($null -eq $Exception) { return $false }
    $win32 = ($Exception.HResult -band 0xFFFF)
    return ($win32 -eq 0x20 -or $win32 -eq 0x21)
}

function Assert-NoPendingTransaction {
    param([string]$TargetPrefix)
    $txnPath = Join-Path $TargetPrefix $script:TxnFileName
    if (Test-PathOrLinkExists -LiteralPath $txnPath) {
        $txnAttrs = $null
        try {
            $txnAttrs = Get-PathAttributesOrNull -LiteralPath $txnPath
        } catch {
            $txnAttrs = $null
        }
        if ($null -ne $txnAttrs -and (($txnAttrs -band [System.IO.FileAttributes]::ReparsePoint) -ne 0)) {
            Fail "refusing symlink/junction/reparse point at transaction path: '$txnPath'."
        }
        $summary = ''
        try {
            if ($null -ne $txnAttrs -and (($txnAttrs -band [System.IO.FileAttributes]::Directory) -eq 0)) {
                $fs = [System.IO.FileStream]::new(
                    $txnPath,
                    [System.IO.FileMode]::Open,
                    [System.IO.FileAccess]::Read,
                    [System.IO.FileShare]::ReadWrite
                )
                try {
                    $buf = New-Object byte[] $script:MaxTxnDiagnosticBytes
                    $totalRead = 0
                    while ($totalRead -lt $buf.Length) {
                        $n = $fs.Read($buf, $totalRead, $buf.Length - $totalRead)
                        if ($n -le 0) { break }
                        $totalRead += $n
                    }
                    $rawTxn = [System.Text.Encoding]::UTF8.GetString($buf, 0, $totalRead)
                } finally {
                    $fs.Dispose()
                }
                if ($rawTxn.Length -gt 512) { $rawTxn = $rawTxn.Substring(0, 512) }
                $summary = (($rawTxn -replace '[\x00-\x08\x0B\x0C\x0E-\x1F]+', ' ') -replace '[\r\n]+', '; ').Trim('; ')
            }
        } catch {
            $summary = 'unreadable transaction file'
        }
        $detail = if ([string]::IsNullOrEmpty($summary)) { '' } else { ": $summary" }
        Fail "incomplete prior SpecBank swap detected ('$txnPath'$detail); inspect and recover manually from the recorded backup directory before retrying."
    }
}

function Assert-PrefixOwnership {
    param(
        [string]$TargetPrefix,
        [switch]$IgnoreLockFile
    )
    $prefixAttrs = Get-PathAttributesOrNull -LiteralPath $TargetPrefix
    if ($null -eq $prefixAttrs) {
        return [pscustomobject]@{
            Exists                 = $false
            IsUpgrade              = $false
            PreviousManagedEntries = @()
        }
    }
    if (($prefixAttrs -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
        Fail "refusing symlink/junction install prefix: '$TargetPrefix'."
    }
    if (($prefixAttrs -band [System.IO.FileAttributes]::Directory) -eq 0) {
        Fail "-Prefix exists and is not a directory: '$TargetPrefix'."
    }

    # Checked enumeration (throws on EACCES/I/O error rather than misclassifying as empty)
    $entryPaths = [System.IO.Directory]::GetFileSystemEntries($TargetPrefix)
    $childNames = New-Object System.Collections.Generic.List[string]
    $sawLock = $false
    foreach ($ep in $entryPaths) {
        $leaf = [System.IO.Path]::GetFileName($ep)
        if ($leaf.Equals($script:TxnFileName, [System.StringComparison]::OrdinalIgnoreCase)) {
            Assert-NoPendingTransaction -TargetPrefix $TargetPrefix
        }
        if ($leaf.Equals($script:LockFileName, [System.StringComparison]::OrdinalIgnoreCase)) {
            $sawLock = $true
            continue
        }
        $childNames.Add($leaf) | Out-Null
    }

    if ($sawLock) {
        $lockPath = Join-Path $TargetPrefix $script:LockFileName
        if (Test-PathOrLinkExists -LiteralPath $lockPath) {
            $lockAttrs = Get-PathAttributesOrNull -LiteralPath $lockPath
            if ($null -eq $lockAttrs -or
                (($lockAttrs -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) -or
                (($lockAttrs -band [System.IO.FileAttributes]::Directory) -ne 0)) {
                Fail "refusing unsafe lock path inside install prefix: '$lockPath'."
            }
            if (-not $IgnoreLockFile) {
                # Acquire exclusive access to distinguish an active handle from an abandoned lock file (CT1-31, CT1-25)
                $probeStream = $null
                try {
                    try {
                        $probeStream = [System.IO.FileStream]::new(
                            $lockPath,
                            [System.IO.FileMode]::Open,
                            [System.IO.FileAccess]::ReadWrite,
                            [System.IO.FileShare]::None
                        )
                    } catch [System.IO.FileNotFoundException] {
                        # Lock was just cleaned up by a finishing process; re-check below
                        $probeStream = $null
                    } catch [System.IO.IOException] {
                        if (Test-IsSharingOrLockViolation -Exception $_.Exception) {
                            Fail "another specbank installation/upgrade is currently holding the lock for '$TargetPrefix'."
                        }
                        Fail "failed to probe lock file '$lockPath' ($($_.Exception.GetType().Name), HResult=0x$($_.Exception.HResult.ToString('X8'))): $($_.Exception.Message)"
                    } catch {
                        Fail "failed to probe lock file '$lockPath' ($($_.Exception.GetType().Name)): $($_.Exception.Message)"
                    }

                    # Recheck directory contents while holding the exclusive probe handle
                    $rechecked = [System.IO.Directory]::GetFileSystemEntries($TargetPrefix)
                    $childNames.Clear()
                    foreach ($ep in $rechecked) {
                        $leaf = [System.IO.Path]::GetFileName($ep)
                        if ($leaf.Equals($script:TxnFileName, [System.StringComparison]::OrdinalIgnoreCase)) {
                            Assert-NoPendingTransaction -TargetPrefix $TargetPrefix
                        }
                        if ($leaf.Equals($script:LockFileName, [System.StringComparison]::OrdinalIgnoreCase)) {
                            continue
                        }
                        $childNames.Add($leaf) | Out-Null
                    }
                } finally {
                    if ($null -ne $probeStream) {
                        $probeStream.Dispose()
                    }
                }
            }
        }
    }

    if ($childNames.Count -eq 0) {
        return [pscustomobject]@{
            Exists                 = $true
            IsUpgrade              = $false
            PreviousManagedEntries = @()
        }
    }

    $markerPath = Join-Path $TargetPrefix $script:MarkerFileName
    $marker = Read-OwnershipMarker -MarkerPath $markerPath
    if ($null -eq $marker) {
        Fail "refusing to install into non-empty directory '$TargetPrefix' without a valid $($script:MarkerFileName) ownership marker; choose a dedicated empty directory (e.g. %LOCALAPPDATA%\specbank)."
    }

    return [pscustomobject]@{
        Exists                 = $true
        IsUpgrade              = $true
        PreviousManagedEntries = @($marker.managedEntries)
    }
}

function Assert-AllowedDownloadUri {
    param([string]$Url)
    $uri = $null
    try {
        $uri = [System.Uri]$Url
    } catch {
        Fail "refusing malformed download URL: $(Format-SanitizedUrl $Url)"
    }
    if (-not $uri.IsAbsoluteUri) {
        Fail "refusing non-absolute download URL: $(Format-SanitizedUrl $Url)"
    }
    if ($uri.Scheme -cne 'https') {
        Fail "refusing non-HTTPS download or redirect target: $(Format-SanitizedUrl $Url)"
    }
    if (-not $uri.IsDefaultPort) {
        Fail "refusing non-default port in download URL: $(Format-SanitizedUrl $Url)"
    }
    if (-not [string]::IsNullOrEmpty($uri.UserInfo)) {
        Fail "refusing credentials in download URL: $(Format-SanitizedUrl $Url)"
    }
    $hostLower = $uri.Host.ToLowerInvariant()
    if ($script:AllowedDownloadHosts -notcontains $hostLower) {
        Fail "refusing download or redirect to non-allowlisted host '$hostLower': $(Format-SanitizedUrl $Url)"
    }
}

# Monotonic wall-time bounded HTTPS downloader with strict redirect host allowlist and live byte ceiling.
function Invoke-HttpsDownload {
    param(
        [string]$Url,
        [string]$DestinationPath,
        [int64]$MaxBytes,
        [int64]$TotalTimeoutMs = 0
    )
    if ($TotalTimeoutMs -le 0) {
        $TotalTimeoutMs = [int64]$script:MaxDownloadTotalMs
    }
    if (-not $Url.StartsWith("$($script:RepoUrl)/releases/download/", [System.StringComparison]::Ordinal)) {
        Fail "refusing download from unexpected URL: $(Format-SanitizedUrl $Url)"
    }
    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    $currentUrl = $Url
    $maxRedirects = 5
    for ($hop = 0; $hop -le $maxRedirects; $hop++) {
        $remainingMs = $TotalTimeoutMs - $sw.ElapsedMilliseconds
        if ($remainingMs -le 0) {
            Fail "download exceeded total wall-time budget (${TotalTimeoutMs}ms) for $(Format-SanitizedUrl $currentUrl)."
        }
        Assert-AllowedDownloadUri -Url $currentUrl

        $req = [System.Net.HttpWebRequest]::Create($currentUrl)
        $req.Method = 'GET'
        $req.AllowAutoRedirect = $false
        $req.Timeout = [int][Math]::Min(30000L, $remainingMs)
        $req.ReadWriteTimeout = [int][Math]::Min(300000L, $remainingMs)
        $req.UserAgent = 'specbank-installer/0.2.0'

        $resp = $null
        try {
            $respTask = $req.GetResponseAsync()
            $waitRespMs = [int][Math]::Max(1L, $TotalTimeoutMs - $sw.ElapsedMilliseconds)
            try {
                if (-not $respTask.Wait($waitRespMs)) {
                    $req.Abort()
                    Fail "download exceeded total wall-time budget (${TotalTimeoutMs}ms) awaiting response from $(Format-SanitizedUrl $currentUrl)."
                }
                $resp = $respTask.GetAwaiter().GetResult()
            } catch [System.AggregateException] {
                $inner = $_.Exception.InnerException
                if ($inner -is [System.Net.WebException] -and $null -ne $inner.Response) {
                    $resp = $inner.Response
                } else {
                    $statusDetail = if ($inner -is [System.Net.WebException]) { $inner.Status } else { $inner.Message }
                    Fail "download failed at $(Format-SanitizedUrl $currentUrl) (status: $statusDetail)."
                }
            } catch [System.Net.WebException] {
                if ($null -ne $_.Exception.Response) {
                    $resp = $_.Exception.Response
                } else {
                    Fail "download failed at $(Format-SanitizedUrl $currentUrl) (status: $($_.Exception.Status))."
                }
            }

            $code = [int]$resp.StatusCode
            if ($code -ge 300 -and $code -lt 400) {
                $loc = $resp.Headers['Location']
                if ([string]::IsNullOrWhiteSpace($loc)) {
                    Fail "HTTP $code redirect without Location header from $(Format-SanitizedUrl $currentUrl)."
                }
                $currentUrl = [System.Uri]::new([System.Uri]$currentUrl, $loc).AbsoluteUri
                continue
            }
            if ($code -ne 200) {
                Fail "HTTP $code while downloading $(Format-SanitizedUrl $currentUrl)."
            }
            if ($resp.ContentLength -gt $MaxBytes) {
                Fail "remote file exceeds maximum allowed size ($MaxBytes bytes) at $(Format-SanitizedUrl $currentUrl)."
            }

            $respStream = $resp.GetResponseStream()
            $completed = $false
            try {
                $fileStream = [System.IO.FileStream]::new(
                    $DestinationPath,
                    [System.IO.FileMode]::Create,
                    [System.IO.FileAccess]::Write,
                    [System.IO.FileShare]::None
                )
                try {
                    $buffer = New-Object byte[] 65536
                    $totalRead = [int64]0
                    while ($true) {
                        $remainingMs = $TotalTimeoutMs - $sw.ElapsedMilliseconds
                        if ($remainingMs -le 0) {
                            $req.Abort()
                            Fail "download exceeded total wall-time budget (${TotalTimeoutMs}ms) while streaming $(Format-SanitizedUrl $currentUrl)."
                        }
                        $readTask = $respStream.ReadAsync($buffer, 0, $buffer.Length)
                        if (-not $readTask.Wait([int][Math]::Min([int64][int]::MaxValue, $remainingMs))) {
                            $req.Abort()
                            try { $readTask.Wait(500) | Out-Null } catch {}
                            Fail "download exceeded total wall-time budget (${TotalTimeoutMs}ms) while streaming $(Format-SanitizedUrl $currentUrl)."
                        }
                        $bytesRead = $readTask.GetAwaiter().GetResult()
                        if ($bytesRead -le 0) {
                            break
                        }
                        $totalRead += $bytesRead
                        if ($totalRead -gt $MaxBytes) {
                            $req.Abort()
                            Fail "download stream exceeded maximum size limit ($MaxBytes bytes) at $(Format-SanitizedUrl $currentUrl)."
                        }
                        $fileStream.Write($buffer, 0, $bytesRead)
                    }
                    if ($totalRead -le 0) {
                        Fail "downloaded file is empty from $(Format-SanitizedUrl $currentUrl)."
                    }
                    $completed = $true
                } finally {
                    $fileStream.Dispose()
                }
            } finally {
                $respStream.Dispose()
                if (-not $completed -and (Test-Path -LiteralPath $DestinationPath)) {
                    Remove-Item -LiteralPath $DestinationPath -Force -ErrorAction SilentlyContinue
                }
            }
            return
        } finally {
            if ($null -ne $resp) {
                $resp.Dispose()
            }
        }
    }
    Fail "exceeded maximum redirect limit ($maxRedirects) while downloading $(Format-SanitizedUrl $Url)."
}

function Assert-ArchiveSha256 {
    param(
        [string]$SumsPath,
        [string]$ArchivePath,
        [string]$ArchiveName,
        [System.IO.Stream]$ArchiveStream = $null
    )
    $sumsInfo = Get-Item -LiteralPath $SumsPath -Force
    if ($sumsInfo.Length -le 0 -or $sumsInfo.Length -gt $script:MaxChecksumsBytes) {
        Fail "SHA256SUMS.txt size ($($sumsInfo.Length) bytes) outside allowed bounds (1..$($script:MaxChecksumsBytes))."
    }

    $lines = @(Get-Content -LiteralPath $SumsPath -Encoding UTF8)
    $matchCount = 0
    $expectedHash = ''
    foreach ($rawLine in $lines) {
        if ($null -eq $rawLine) { continue }
        $line = $rawLine.Trim()
        if ($line -match '^([0-9a-fA-F]{64})\s+\*?(\./)?([^\s]+)$') {
            $hashVal = $Matches[1].ToLowerInvariant()
            $fileVal = $Matches[3]
            if ($fileVal -ceq $ArchiveName) {
                $expectedHash = $hashVal
                $matchCount++
            }
        }
    }
    if ($matchCount -eq 0) {
        Fail "SHA256SUMS.txt does not contain an entry for '$ArchiveName'."
    }
    if ($matchCount -gt 1) {
        Fail "SHA256SUMS.txt contains multiple entries ($matchCount) for '$ArchiveName'."
    }

    $ownsStream = $false
    $streamToHash = $ArchiveStream
    if ($null -eq $streamToHash) {
        $streamToHash = [System.IO.FileStream]::new(
            $ArchivePath,
            [System.IO.FileMode]::Open,
            [System.IO.FileAccess]::Read,
            [System.IO.FileShare]::Read
        )
        $ownsStream = $true
    }
    try {
        if ($streamToHash.Length -le 0 -or $streamToHash.Length -gt $script:MaxArchiveBytes) {
            Fail "archive size ($($streamToHash.Length) bytes) outside allowed bounds (1..$($script:MaxArchiveBytes))."
        }
        $streamToHash.Position = 0
        $sha256 = [System.Security.Cryptography.SHA256]::Create()
        try {
            $digestBytes = $sha256.ComputeHash($streamToHash)
            $actualHash = ([System.BitConverter]::ToString($digestBytes) -replace '-', '').ToLowerInvariant()
        } finally {
            $sha256.Dispose()
        }
    } finally {
        if ($ownsStream) {
            $streamToHash.Dispose()
        }
    }
    if ($actualHash -cne $expectedHash) {
        Fail "SHA-256 verification FAILED for $ArchiveName (expected $expectedHash, got $actualHash); aborting without extraction."
    }
    Write-Info "SHA-256 verified ($actualHash)"
}

function Expand-VerifiedZip {
    param(
        [string]$ArchivePath,
        [string]$ExpectedRoot,
        [string]$StageDir,
        [System.IO.Stream]$ArchiveStream = $null
    )
    Add-Type -AssemblyName System.IO.Compression
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    [System.IO.Directory]::CreateDirectory($StageDir) | Out-Null
    $stageFull = [System.IO.Path]::GetFullPath($StageDir)
    if (-not $stageFull.EndsWith([System.IO.Path]::DirectorySeparatorChar)) {
        $stageFullWithSep = $stageFull + [System.IO.Path]::DirectorySeparatorChar
    } else {
        $stageFullWithSep = $stageFull
    }

    $ownsStream = $false
    $zipStream = $ArchiveStream
    if ($null -eq $zipStream) {
        $zipStream = [System.IO.FileStream]::new(
            $ArchivePath,
            [System.IO.FileMode]::Open,
            [System.IO.FileAccess]::Read,
            [System.IO.FileShare]::Read
        )
        $ownsStream = $true
    }
    try {
        $zipStream.Position = 0
        $zip = [System.IO.Compression.ZipArchive]::new($zipStream, [System.IO.Compression.ZipArchiveMode]::Read, $true)
        try {
        if ($zip.Entries.Count -eq 0) {
            Fail 'archive is empty.'
        }
        if ($zip.Entries.Count -gt $script:MaxArchiveEntries) {
            Fail "archive exceeds maximum entry limit ($($script:MaxArchiveEntries))."
        }

        $declaredTotal = [int64]0
        $seenPaths = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
        $regularFiles = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::Ordinal)
        $validatedEntries = New-Object System.Collections.Generic.List[object]

        # Pass 1: validate EVERY archive entry before writing a single byte to disk
        foreach ($entry in $zip.Entries) {
            $rawName = $entry.FullName
            if ([string]::IsNullOrEmpty($rawName)) {
                Fail 'archive contains an empty entry name.'
            }
            if ($rawName.IndexOf([char]0) -ge 0 -or $rawName -match '[\x00-\x1F]') {
                Fail 'archive contains control characters in entry path.'
            }
            if ($rawName.Contains(':')) {
                Fail "refusing drive/ADS colon in archive entry: $rawName"
            }
            if ($rawName.StartsWith('/') -or $rawName.StartsWith('\')) {
                Fail "refusing absolute or UNC archive entry: $rawName"
            }

            $normalized = $rawName.Replace('\', '/')
            $isDir = $normalized.EndsWith('/')

            # Reject symlinks and non-regular Unix file types encoded in Zip ExternalAttributes
            $unixAttr = ($entry.ExternalAttributes -shr 16) -band 0xFFFF
            $unixType = $unixAttr -band 0xF000
            if ($unixType -eq 0xA000) {
                Fail "refusing symlink entry in archive: $rawName"
            }
            if ($unixType -ne 0) {
                if ($isDir -and $unixType -ne 0x4000) {
                    Fail "refusing non-directory entry with trailing slash in archive: $rawName"
                }
                if (-not $isDir -and $unixType -ne 0x8000) {
                    Fail "refusing non-regular file entry in archive: $rawName"
                }
            }

            $trimmed = $normalized.TrimEnd('/')
            if ([string]::IsNullOrEmpty($trimmed)) {
                Fail "refusing degenerate archive entry: $rawName"
            }

            $segments = $trimmed.Split('/')
            foreach ($seg in $segments) {
                if ([string]::IsNullOrEmpty($seg) -or $seg -eq '.' -or $seg -eq '..') {
                    Fail "refusing path traversal segment in archive entry: $rawName"
                }
                if ($seg -ne $seg.TrimEnd('.', ' ')) {
                    Fail "refusing archive entry segment with trailing dot or space ('$seg'): $rawName"
                }
                if ($seg -imatch '^(CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])(\.|$)') {
                    Fail "refusing Win32 reserved device name segment ('$seg') in archive entry: $rawName"
                }
            }
            if ($segments[0] -cne $ExpectedRoot) {
                Fail "refusing archive entry outside expected root '$ExpectedRoot': $rawName"
            }

            # Reject duplicate or case-colliding paths (I03)
            if (-not $seenPaths.Add($trimmed)) {
                Fail "refusing duplicate or case-colliding archive entry: $rawName"
            }

            if ($entry.Length -lt 0) {
                Fail "invalid negative entry size in archive: $rawName"
            }
            if ($isDir -and $entry.Length -ne 0) {
                Fail "refusing directory entry with non-zero data in archive: $rawName"
            }
            if ($entry.Length -gt $script:MaxMemberBytes) {
                Fail "archive entry '$rawName' exceeds per-member ceiling ($($script:MaxMemberBytes) bytes)."
            }
            $declaredTotal += $entry.Length
            if ($declaredTotal -gt $script:MaxUncompressedBytes) {
                Fail "archive uncompressed size exceeds safety ceiling ($($script:MaxUncompressedBytes) bytes)."
            }

            $relNative = [System.IO.Path]::Combine([string[]]$segments)
            $destPath = [System.IO.Path]::GetFullPath((Join-Path $stageFull $relNative))
            if (-not $destPath.StartsWith($stageFullWithSep, [System.StringComparison]::OrdinalIgnoreCase)) {
                Fail "refusing path escape outside staging directory: $rawName"
            }

            if (-not $isDir -and $segments.Count -ge 2) {
                $relUnderRoot = ($segments[1..($segments.Count - 1)] -join '/')
                $regularFiles.Add($relUnderRoot) | Out-Null
            }

            $validatedEntries.Add([pscustomobject]@{
                Entry    = $entry
                IsDir    = $isDir
                DestPath = $destPath
            }) | Out-Null
        }

        # Verify ALL required release payload members exist as regular files BEFORE extracting (I03)
        $missing = New-Object System.Collections.Generic.List[string]
        foreach ($reqFile in $script:RequiredPayloadFiles) {
            if (-not $regularFiles.Contains($reqFile)) {
                $missing.Add($reqFile) | Out-Null
            }
        }
        if ($missing.Count -gt 0) {
            Fail ("archive is missing required SpecBank payload file(s): " + ($missing -join ', '))
        }

        # Pass 2: extract validated entries with live per-member and cumulative decompressed-byte accounting
        $actualTotal = [int64]0
        $buffer = New-Object byte[] 65536
        foreach ($item in $validatedEntries) {
            if ($item.IsDir) {
                [System.IO.Directory]::CreateDirectory($item.DestPath) | Out-Null
                continue
            }
            $parentDir = [System.IO.Path]::GetDirectoryName($item.DestPath)
            if (-not [string]::IsNullOrEmpty($parentDir)) {
                [System.IO.Directory]::CreateDirectory($parentDir) | Out-Null
            }
            $inStream = $item.Entry.Open()
            try {
                $outStream = [System.IO.FileStream]::new(
                    $item.DestPath,
                    [System.IO.FileMode]::CreateNew,
                    [System.IO.FileAccess]::Write,
                    [System.IO.FileShare]::None
                )
                try {
                    $memberBytes = [int64]0
                    while (($read = $inStream.Read($buffer, 0, $buffer.Length)) -gt 0) {
                        $memberBytes += $read
                        $actualTotal += $read
                        if ($memberBytes -gt $script:MaxMemberBytes) {
                            Fail "archive entry exceeded per-member safety ceiling ($($script:MaxMemberBytes) bytes)."
                        }
                        if ($actualTotal -gt $script:MaxUncompressedBytes) {
                            Fail "archive decompressed stream exceeded safety ceiling ($($script:MaxUncompressedBytes) bytes)."
                        }
                        $outStream.Write($buffer, 0, $read)
                    }
                    if ($memberBytes -ne $item.Entry.Length) {
                        Fail "archive entry decompressed length mismatch ($memberBytes vs declared $($item.Entry.Length))."
                    }
                } finally {
                    $outStream.Dispose()
                }
            } finally {
                $inStream.Dispose()
            }
        }
        } finally {
            $zip.Dispose()
        }
    } finally {
        if ($ownsStream) {
            $zipStream.Dispose()
        }
    }

    # Post-extraction disk verification: regular files, non-zero size, zero reparse points (I03)
    $extractedRoot = Join-Path $stageFull $ExpectedRoot
    if (-not (Test-Path -LiteralPath $extractedRoot -PathType Container)) {
        Fail "extracted archive root missing: $ExpectedRoot"
    }
    Assert-TreeReparseFree -LiteralPath $extractedRoot -Context 'extracted archive'
    foreach ($reqFile in $script:RequiredPayloadFiles) {
        $fullReq = Join-Path $extractedRoot ($reqFile.Replace('/', '\'))
        if (-not (Test-Path -LiteralPath $fullReq -PathType Leaf)) {
            Fail "post-extraction check failed: required regular file missing: $reqFile"
        }
        $reqInfo = Get-Item -LiteralPath $fullReq -Force
        if (($reqInfo.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0 -or $reqInfo.Length -le 0) {
            Fail "post-extraction check failed: invalid or empty required file: $reqFile"
        }
    }
    foreach ($managed in $script:ManagedEntries) {
        $managedPath = Join-Path $extractedRoot $managed
        if (-not (Test-Path -LiteralPath $managedPath)) {
            Fail "post-extraction check failed: managed payload entry missing: $managed"
        }
    }
}

function Stop-ProcessBestEffort {
    param([System.Diagnostics.Process]$Process)
    if ($null -eq $Process) { return }
    try {
        if (-not $Process.HasExited) {
            try {
                # .NET 5+ supports killing the entire process tree
                $Process.Kill($true)
            } catch {
                $Process.Kill()
            }
            $Process.WaitForExit(3000) | Out-Null
        }
    } catch {
        # Process already exited or cannot be signaled
    }
}

# Bounded version probe: starts process without shell, drains stdout and stderr concurrently
# under strict byte caps and a wall-clock deadline, terminates & reaps on failure (CT1-22).
function Assert-SpecBankVersion {
    param(
        [string]$BinaryPath,
        [string]$ExpectedTag,
        [int]$TimeoutMs = 0,
        [int]$MaxOutputBytes = 0
    )
    if ($TimeoutMs -le 0) { $TimeoutMs = $script:VersionProbeTimeoutMs }
    if ($MaxOutputBytes -le 0) { $MaxOutputBytes = $script:MaxVersionOutputBytes }

    if (-not (Test-Path -LiteralPath $BinaryPath -PathType Leaf)) {
        Fail "binary not found for version check: $BinaryPath"
    }
    $binInfo = Get-Item -LiteralPath $BinaryPath -Force
    if (($binInfo.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
        Fail "refusing symlink/reparse point for version check: $BinaryPath"
    }

    $expectedVer = $ExpectedTag.Substring(1) # strip leading 'v'
    $psi = [System.Diagnostics.ProcessStartInfo]::new()
    $psi.FileName = $BinaryPath
    $psi.Arguments = '--version'
    $psi.UseShellExecute = $false
    $psi.CreateNoWindow = $true
    $psi.RedirectStandardInput = $true
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true

    $proc = [System.Diagnostics.Process]::new()
    $proc.StartInfo = $psi
    $outMem = New-Object System.IO.MemoryStream
    $timedOut = $false
    $overflowed = $false
    $overflowStream = ''
    $exitCode = -1

    try {
        if (-not $proc.Start()) {
            Fail "failed to start binary for version check: $BinaryPath"
        }
        try { $proc.StandardInput.Close() } catch {}

        $sw = [System.Diagnostics.Stopwatch]::StartNew()
        $outBuf = New-Object byte[] 1024
        $errBuf = New-Object byte[] 1024
        $outTotal = 0
        $errTotal = 0
        $outBase = $proc.StandardOutput.BaseStream
        $errBase = $proc.StandardError.BaseStream
        $outTask = $outBase.ReadAsync($outBuf, 0, $outBuf.Length)
        $errTask = $errBase.ReadAsync($errBuf, 0, $errBuf.Length)

        while ($null -ne $outTask -or $null -ne $errTask -or -not $proc.HasExited) {
            $remainingMs = $TimeoutMs - [int]$sw.ElapsedMilliseconds
            if ($remainingMs -le 0) {
                $timedOut = $true
                break
            }

            $waitList = New-Object 'System.Collections.Generic.List[System.Threading.Tasks.Task]'
            if ($null -ne $outTask) { $waitList.Add($outTask) | Out-Null }
            if ($null -ne $errTask) { $waitList.Add($errTask) | Out-Null }

            $sliceMs = [Math]::Min($remainingMs, 100)
            if ($waitList.Count -gt 0) {
                try {
                    [System.Threading.Tasks.Task]::WaitAny($waitList.ToArray(), $sliceMs) | Out-Null
                } catch {
                    # Task fault handled when inspecting task completion below
                }
            } else {
                $proc.WaitForExit($sliceMs) | Out-Null
            }

            if ($null -ne $outTask -and $outTask.IsCompleted) {
                $n = 0
                try {
                    $n = $outTask.GetAwaiter().GetResult()
                } catch {
                    $n = 0
                }
                if ($n -le 0) {
                    $outTask = $null
                } else {
                    $outTotal += $n
                    if ($outTotal -gt $MaxOutputBytes) {
                        $overflowed = $true
                        $overflowStream = 'stdout'
                        break
                    }
                    $outMem.Write($outBuf, 0, $n)
                    $outTask = $outBase.ReadAsync($outBuf, 0, $outBuf.Length)
                }
            }

            if ($null -ne $errTask -and $errTask.IsCompleted) {
                $nErr = 0
                try {
                    $nErr = $errTask.GetAwaiter().GetResult()
                } catch {
                    $nErr = 0
                }
                if ($nErr -le 0) {
                    $errTask = $null
                } else {
                    $errTotal += $nErr
                    if ($errTotal -gt $MaxOutputBytes) {
                        $overflowed = $true
                        $overflowStream = 'stderr'
                        break
                    }
                    $errTask = $errBase.ReadAsync($errBuf, 0, $errBuf.Length)
                }
            }
        }

        if ($timedOut -or $overflowed) {
            Stop-ProcessBestEffort -Process $proc
        } else {
            $exitCode = $proc.ExitCode
        }
        $rawBytes = $outMem.ToArray()
    } finally {
        Stop-ProcessBestEffort -Process $proc
        $proc.Dispose()
        $outMem.Dispose()
    }

    if ($timedOut) {
        Fail "binary --version probe timed out after ${TimeoutMs}ms: $BinaryPath"
    }
    if ($overflowed) {
        Fail "binary --version $overflowStream output exceeded safety ceiling ($MaxOutputBytes bytes): $BinaryPath"
    }
    if ($exitCode -ne 0) {
        Fail "binary failed --version check (exit $exitCode): $BinaryPath"
    }

    foreach ($b in $rawBytes) {
        if ($b -eq 0) {
            Fail "binary produced NUL bytes in --version output: $BinaryPath"
        }
    }
    $text = [System.Text.Encoding]::UTF8.GetString($rawBytes)
    $rawLines = $text -split "`r?`n"

    $firstLine = ''
    foreach ($ln in $rawLines) {
        if (-not [string]::IsNullOrWhiteSpace($ln)) {
            $firstLine = $ln.Trim()
            break
        }
    }
    if ([string]::IsNullOrWhiteSpace($firstLine)) {
        Fail "binary produced empty --version output: $BinaryPath"
    }
    $normalized = $firstLine
    if ($normalized -cmatch '^specbank\s+(.+)$') {
        $normalized = $Matches[1].Trim()
    }
    if ($normalized.StartsWith('v', [System.StringComparison]::Ordinal)) {
        $normalized = $normalized.Substring(1)
    }
    if ($normalized -cne $expectedVer) {
        Fail "version mismatch for '$BinaryPath': expected '$expectedVer' (tag $ExpectedTag), got '$firstLine'."
    }
    return $firstLine
}

function Write-OwnershipMarkerFile {
    param(
        [string]$DestinationPath,
        [string]$Tag
    )
    $payload = [ordered]@{
        managedBy      = 'specbank'
        schemaVersion  = 1
        version        = $Tag
        triple         = $script:TargetTriple
        managedEntries = @($script:ManagedEntries)
    }
    $json = ($payload | ConvertTo-Json -Depth 4) + "`n"
    [System.IO.File]::WriteAllText($DestinationPath, $json, [System.Text.UTF8Encoding]::new($false))
}

function Install-ManagedPayload {
    param(
        [string]$ExtractedRoot,
        [string]$TargetPrefix,
        [string]$ExpectedTag
    )
    $script:PostCommitCleanupWarnings.Clear()

    # Re-check ancestor chain & ownership BEFORE touching or creating prefix (I01, I04)
    Assert-PrefixAncestorsSafe -NormalizedPrefix $TargetPrefix
    $preCheck = Assert-PrefixOwnership -TargetPrefix $TargetPrefix

    $createdPrefix = $false
    if (-not $preCheck.Exists) {
        [System.IO.Directory]::CreateDirectory($TargetPrefix) | Out-Null
        $createdPrefix = $true
    }
    Assert-PrefixAncestorsSafe -NormalizedPrefix $TargetPrefix

    # Acquire exclusive per-prefix lock (I02, CT1-25, CT1-31)
    $lockPath = Join-Path $TargetPrefix $script:LockFileName
    if (Test-PathOrLinkExists -LiteralPath $lockPath) {
        $lockAttrs = Get-PathAttributesOrNull -LiteralPath $lockPath
        if ($null -eq $lockAttrs -or
            (($lockAttrs -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) -or
            (($lockAttrs -band [System.IO.FileAttributes]::Directory) -ne 0)) {
            Fail "refusing unsafe lock path inside install prefix: '$lockPath'."
        }
    }

    $lockStream = $null
    $committed = $false
    $preserveAllOnRollbackFailure = $false
    try {
        try {
            $lockStream = [System.IO.FileStream]::new(
                $lockPath,
                [System.IO.FileMode]::OpenOrCreate,
                [System.IO.FileAccess]::ReadWrite,
                [System.IO.FileShare]::None
            )
        } catch [System.IO.IOException] {
            if (Test-IsSharingOrLockViolation -Exception $_.Exception) {
                Fail "another specbank installation/upgrade is currently holding the lock for '$TargetPrefix'."
            }
            Fail "failed to acquire lock file '$lockPath' ($($_.Exception.GetType().Name), HResult=0x$($_.Exception.HResult.ToString('X8'))): $($_.Exception.Message)"
        } catch {
            Fail "failed to acquire lock file '$lockPath' ($($_.Exception.GetType().Name)): $($_.Exception.Message)"
        }

        # Re-verify ownership AFTER holding lock (closes TOCTOU race) (I01)
        $ownership = Assert-PrefixOwnership -TargetPrefix $TargetPrefix -IgnoreLockFile

        # Fail-closed upgrade collision guard (CT1-02):
        # Every existing new destination (other than marker) MUST be explicitly owned by previous marker.
        $prevOwned = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
        $entriesToBackup = New-Object System.Collections.Generic.List[string]
        if ($ownership.IsUpgrade) {
            foreach ($prevName in @($ownership.PreviousManagedEntries)) {
                if ($prevOwned.Add($prevName)) {
                    $entriesToBackup.Add($prevName) | Out-Null
                }
            }
            $entriesToBackup.Add($script:MarkerFileName) | Out-Null
        }

        foreach ($newName in $script:ManagedEntries) {
            $dest = Join-Path $TargetPrefix $newName
            if (Test-PathOrLinkExists -LiteralPath $dest) {
                if (-not $ownership.IsUpgrade -or -not $prevOwned.Contains($newName)) {
                    Fail "refusing upgrade collision: '$dest' exists but is not listed as owned in $($script:MarkerFileName); move or remove it manually before upgrading."
                }
            }
        }

        # Reject top-level AND nested symlinks/junctions/reparse points (including dangling links)
        # across every existing managed/backup/activation target BEFORE moving or deleting anything.
        $symlinkCheckSet = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
        foreach ($name in @($entriesToBackup) + @($script:ManagedEntries) + @($script:MarkerFileName)) {
            if ($symlinkCheckSet.Add($name)) {
                $dest = Join-Path $TargetPrefix $name
                Assert-TreeReparseFree -LiteralPath $dest -Context 'install prefix'
            }
        }

        # Stage complete new payload + new ownership marker on destination volume first
        $runId = [guid]::NewGuid().ToString('N')
        $localStage = Join-Path $TargetPrefix ('.specbank-stage-' + $runId)
        $backupDir = Join-Path $TargetPrefix ('.specbank-prev-' + $runId)
        $txnPath = Join-Path $TargetPrefix $script:TxnFileName
        [System.IO.Directory]::CreateDirectory($localStage) | Out-Null
        [System.IO.Directory]::CreateDirectory($backupDir) | Out-Null

        $backedUp = New-Object System.Collections.Generic.List[string]
        $activated = New-Object System.Collections.Generic.List[string]
        $swapStarted = $false
        $rollbackVerifiedClean = $false
        $installedVersion = ''

        try {
            foreach ($name in $script:ManagedEntries) {
                $src = Join-Path $ExtractedRoot $name
                if (-not (Test-Path -LiteralPath $src)) {
                    Fail "staged payload missing required managed entry: $name"
                }
                Copy-Item -LiteralPath $src -Destination (Join-Path $localStage $name) -Recurse -Force
            }
            Write-OwnershipMarkerFile -DestinationPath (Join-Path $localStage $script:MarkerFileName) -Tag $ExpectedTag

            # Record recoverable transaction metadata before mutating prefix
            Assert-NoPendingTransaction -TargetPrefix $TargetPrefix
            $txnBody = "phase=swapping`nversion=$ExpectedTag`nbackup_dir=$backupDir`nstage_dir=$localStage`n"
            $txnBytes = [System.Text.UTF8Encoding]::new($false).GetBytes($txnBody)
            $txnStream = [System.IO.FileStream]::new(
                $txnPath,
                [System.IO.FileMode]::CreateNew,
                [System.IO.FileAccess]::Write,
                [System.IO.FileShare]::None
            )
            try {
                $txnStream.Write($txnBytes, 0, $txnBytes.Length)
                $txnStream.Flush($true)
            } finally {
                $txnStream.Dispose()
            }
            $swapStarted = $true

            # Step A: Move ONLY previous owned entries + old marker to backup dir (state\ and unowned files untouched)
            foreach ($name in $entriesToBackup) {
                $dest = Join-Path $TargetPrefix $name
                if (Test-PathOrLinkExists -LiteralPath $dest) {
                    Move-Item -LiteralPath $dest -Destination (Join-Path $backupDir $name)
                    $backedUp.Add($name) | Out-Null
                }
            }

            # Step B: Activate new managed entries + new marker (asserting destination absence first)
            foreach ($name in @($script:ManagedEntries) + @($script:MarkerFileName)) {
                $stagedItem = Join-Path $localStage $name
                $dest = Join-Path $TargetPrefix $name
                if (Test-PathOrLinkExists -LiteralPath $dest) {
                    Fail "unexpected destination already exists before activating '$name': $dest"
                }
                Move-Item -LiteralPath $stagedItem -Destination $dest
                $activated.Add($name) | Out-Null
            }

            # Step C: Bounded post-activation --version check BEFORE committing or deleting backup (I02, CT1-22)
            $exePath = Join-Path $TargetPrefix 'bin\specbank.exe'
            $installedVersion = Assert-SpecBankVersion -BinaryPath $exePath -ExpectedTag $ExpectedTag

            # Step D: Commit succeeded -- record committed state immediately before best-effort cleanup
            $committed = $true
            return $installedVersion
        } catch {
            $originalError = $_
            $rollbackErrors = New-Object System.Collections.Generic.List[string]

            # Per-entry rollback: never let one failure abort remaining restorations (CT1-12)
            for ($i = $activated.Count - 1; $i -ge 0; $i--) {
                $actName = $activated[$i]
                $actDest = Join-Path $TargetPrefix $actName
                if (Test-PathOrLinkExists -LiteralPath $actDest) {
                    $removed = $false
                    try {
                        $stageReturn = Join-Path $localStage $actName
                        if ((Test-Path -LiteralPath $localStage) -and -not (Test-PathOrLinkExists -LiteralPath $stageReturn)) {
                            Move-Item -LiteralPath $actDest -Destination $stageReturn
                            $removed = $true
                        }
                    } catch {
                        $removed = $false
                    }
                    if (-not $removed -and (Test-PathOrLinkExists -LiteralPath $actDest)) {
                        try {
                            Assert-TreeReparseFree -LiteralPath $actDest -Context 'rollback target'
                            Remove-Item -LiteralPath $actDest -Recurse -Force
                        } catch {
                            # Checked immediately below
                        }
                    }
                    if (Test-PathOrLinkExists -LiteralPath $actDest) {
                        $rollbackErrors.Add("failed to remove newly activated entry '$actDest'") | Out-Null
                    }
                }
            }

            for ($i = $backedUp.Count - 1; $i -ge 0; $i--) {
                $bakName = $backedUp[$i]
                $bakSrc = Join-Path $backupDir $bakName
                $bakDest = Join-Path $TargetPrefix $bakName
                try {
                    if (-not (Test-PathOrLinkExists -LiteralPath $bakSrc)) {
                        $rollbackErrors.Add("backed-up entry '$bakSrc' is missing during rollback") | Out-Null
                        continue
                    }
                    if (Test-PathOrLinkExists -LiteralPath $bakDest) {
                        $rollbackErrors.Add("cannot restore '$bakName': destination '$bakDest' still exists") | Out-Null
                        continue
                    }
                    Move-Item -LiteralPath $bakSrc -Destination $bakDest
                    if (-not (Test-PathOrLinkExists -LiteralPath $bakDest)) {
                        $rollbackErrors.Add("verification failed after restoring '$bakDest': destination missing") | Out-Null
                    } elseif (Test-PathOrLinkExists -LiteralPath $bakSrc) {
                        $rollbackErrors.Add("verification failed after restoring '$bakName': backup source still present") | Out-Null
                    }
                } catch {
                    $rollbackErrors.Add("failed to restore '$bakName' from '$bakSrc': $($_.Exception.Message)") | Out-Null
                }
            }

            if ($rollbackErrors.Count -eq 0 -and (Test-PathOrLinkExists -LiteralPath $backupDir)) {
                try {
                    $remaining = [System.IO.Directory]::GetFileSystemEntries($backupDir)
                    if ($remaining.Count -eq 0) {
                        # Non-recursive delete only after proven emptiness (CT1-12)
                        [System.IO.Directory]::Delete($backupDir, $false)
                        $rollbackVerifiedClean = $true
                    } else {
                        $rollbackErrors.Add("backup directory '$backupDir' still contains $($remaining.Count) entry(ies) after rollback") | Out-Null
                    }
                } catch {
                    $rollbackErrors.Add("failed to verify/remove backup directory '$backupDir': $($_.Exception.Message)") | Out-Null
                }
            } elseif ($rollbackErrors.Count -eq 0) {
                $rollbackVerifiedClean = $true
            }

            if ($rollbackErrors.Count -gt 0) {
                $preserveAllOnRollbackFailure = $true
                $joinedRollback = ($rollbackErrors -join '; ')
                Fail "$($originalError.Exception.Message) | ROLLBACK INCOMPLETE (manual recovery required; backup retained at '$backupDir', stage at '$localStage', transaction record '$txnPath'): $joinedRollback"
            }

            Fail "$($originalError.Exception.Message); previous installation state verified and restored."
        } finally {
            if ($committed) {
                if (Test-PathOrLinkExists -LiteralPath $txnPath) {
                    try { Remove-Item -LiteralPath $txnPath -Force } catch {
                        $script:PostCommitCleanupWarnings.Add("could not remove transaction record '$txnPath': $($_.Exception.Message)") | Out-Null
                    }
                }
                if (Test-PathOrLinkExists -LiteralPath $backupDir) {
                    try {
                        Assert-TreeReparseFree -LiteralPath $backupDir -Context 'backup directory'
                        Remove-Item -LiteralPath $backupDir -Recurse -Force
                    } catch {
                        $script:PostCommitCleanupWarnings.Add("could not remove backup directory '$backupDir': $($_.Exception.Message)") | Out-Null
                    }
                }
                if (Test-PathOrLinkExists -LiteralPath $localStage) {
                    try {
                        Assert-TreeReparseFree -LiteralPath $localStage -Context 'staging directory'
                        Remove-Item -LiteralPath $localStage -Recurse -Force
                    } catch {
                        $script:PostCommitCleanupWarnings.Add("could not remove staging directory '$localStage': $($_.Exception.Message)") | Out-Null
                    }
                }
            } elseif (-not $preserveAllOnRollbackFailure) {
                if ($rollbackVerifiedClean -or (-not $swapStarted)) {
                    if (Test-PathOrLinkExists -LiteralPath $txnPath) {
                        Remove-Item -LiteralPath $txnPath -Force -ErrorAction SilentlyContinue
                    }
                    if (Test-PathOrLinkExists -LiteralPath $localStage) {
                        try {
                            Assert-TreeReparseFree -LiteralPath $localStage -Context 'staging directory'
                            Remove-Item -LiteralPath $localStage -Recurse -Force -ErrorAction SilentlyContinue
                        } catch {
                            # Retain staging directory if reparse-free status cannot be proven
                        }
                    }
                    if (Test-PathOrLinkExists -LiteralPath $backupDir) {
                        try {
                            $leftBak = [System.IO.Directory]::GetFileSystemEntries($backupDir)
                            if ($leftBak.Count -eq 0) {
                                [System.IO.Directory]::Delete($backupDir, $false)
                            }
                        } catch {
                            # Retain backupDir if emptiness cannot be proven
                        }
                    }
                }
            }
        }
    } finally {
        if ($null -ne $lockStream) {
            $lockStream.Dispose()
            if (Test-PathOrLinkExists -LiteralPath $lockPath) {
                try {
                    Remove-Item -LiteralPath $lockPath -Force
                } catch {
                    if ($committed) {
                        $script:PostCommitCleanupWarnings.Add("could not remove lock file '$lockPath': $($_.Exception.Message)") | Out-Null
                    }
                }
            }
        }
        if ($createdPrefix -and -not $committed -and -not $preserveAllOnRollbackFailure -and (Test-PathOrLinkExists -LiteralPath $TargetPrefix)) {
            try {
                $leftover = [System.IO.Directory]::GetFileSystemEntries($TargetPrefix)
                if ($leftover.Count -eq 0) {
                    [System.IO.Directory]::Delete($TargetPrefix, $false)
                }
            } catch {
                # Retain prefix if emptiness cannot be proven
            }
        }
    }
}

function Get-UpdatedUserPath {
    param(
        [AllowNull()]
        [string]$CurrentPath,
        [string]$BinDir
    )
    if ([string]::IsNullOrWhiteSpace($BinDir)) {
        Fail 'bin directory cannot be empty when updating User PATH.'
    }
    if ($BinDir.Contains(';') -or $BinDir -match '[\x00-\x1F]') {
        Fail "cannot add '$BinDir' to User PATH because it contains ';' or control characters."
    }

    [string[]]$parts = @()
    if (-not [string]::IsNullOrWhiteSpace($CurrentPath)) {
        $parts = @($CurrentPath.Split(';') | Where-Object { -not [string]::IsNullOrWhiteSpace($_) })
    }

    $normalizedBin = $BinDir.TrimEnd('\')
    foreach ($p in $parts) {
        if ($p.TrimEnd('\').Equals($normalizedBin, [System.StringComparison]::OrdinalIgnoreCase)) {
            return [pscustomobject]@{
                Changed = $false
                NewPath = $CurrentPath
            }
        }
    }

    [string[]]$updated = @($parts) + @($BinDir)
    $joined = ($updated -join ';')
    $verified = @($joined.Split(';') | Where-Object { -not [string]::IsNullOrWhiteSpace($_) })
    if ($verified.Count -ne ($parts.Count + 1) -or $verified[$verified.Count - 1] -cne $BinDir) {
        Fail 'internal PATH validation failed; refusing to write User PATH.'
    }
    return [pscustomobject]@{
        Changed = $true
        NewPath = $joined
    }
}

function Send-EnvironmentChangeBroadcast {
    try {
        if (-not ('SpecBankInstaller.NativeEnvBroadcast' -as [type])) {
            Add-Type -Namespace 'SpecBankInstaller' -Name 'NativeEnvBroadcast' -MemberDefinition @'
[System.Runtime.InteropServices.DllImport("user32.dll", SetLastError = true, CharSet = System.Runtime.InteropServices.CharSet.Unicode)]
public static extern System.IntPtr SendMessageTimeoutW(
    System.IntPtr hWnd,
    uint Msg,
    System.UIntPtr wParam,
    string lParam,
    uint fuFlags,
    uint uTimeout,
    out System.UIntPtr lpdwResult
);
'@
        }
        $result = [System.UIntPtr]::Zero
        [void][SpecBankInstaller.NativeEnvBroadcast]::SendMessageTimeoutW(
            [System.IntPtr]0xFFFF,
            0x001A,
            [System.UIntPtr]::Zero,
            'Environment',
            0x0002,
            5000,
            [ref]$result
        )
    } catch {
        # Best-effort notification; registry write has already been persisted and verified
    }
}

# Serializes per-user PATH updates with a named Mutex, preserves REG_EXPAND_SZ / original value kind
# via DoNotExpandEnvironmentNames, verifies after writing, and broadcasts WM_SETTINGCHANGE (CT1-16, CT1-17).
function Add-BinToUserPath {
    param(
        [string]$BinDir,
        [string]$RegistrySubKey = 'Environment',
        [string]$MutexName = 'Local\SpecBank-UserPath-v1',
        [switch]$SkipBroadcast
    )
    if ($BinDir.Contains(';') -or $BinDir -match '[\x00-\x1F]') {
        Fail "cannot add '$BinDir' to User PATH because it contains ';' or control characters."
    }

    $mutex = [System.Threading.Mutex]::new($false, $MutexName)
    $acquired = $false
    try {
        try {
            $acquired = $mutex.WaitOne(15000)
        } catch [System.Threading.AbandonedMutexException] {
            # Safe to proceed: we always re-read the raw registry value inside the critical section
            $acquired = $true
        }
        if (-not $acquired) {
            Fail "timed out waiting for user PATH update lock ('$MutexName'); add '$BinDir' to User PATH manually."
        }

        $envKey = [Microsoft.Win32.Registry]::CurrentUser.OpenSubKey($RegistrySubKey, $true)
        if ($null -eq $envKey) {
            Fail "could not open HKCU\$RegistrySubKey for writing."
        }
        try {
            $rawPath = $envKey.GetValue('Path', $null, [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
            $valueKind = [Microsoft.Win32.RegistryValueKind]::ExpandString
            if ($null -ne $rawPath) {
                $existingKind = $envKey.GetValueKind('Path')
                if ($existingKind -eq [Microsoft.Win32.RegistryValueKind]::ExpandString -or
                    $existingKind -eq [Microsoft.Win32.RegistryValueKind]::String) {
                    $valueKind = $existingKind
                } else {
                    Fail "unsupported registry value kind '$existingKind' on HKCU\$RegistrySubKey\Path; update User PATH manually."
                }
                if ($existingKind -eq [Microsoft.Win32.RegistryValueKind]::ExpandString -and $BinDir.Contains('%')) {
                    Fail "cannot safely append '$BinDir' containing '%' to REG_EXPAND_SZ User PATH; invoke SpecBank directly or update PATH manually."
                }
            } elseif ($BinDir.Contains('%')) {
                $valueKind = [Microsoft.Win32.RegistryValueKind]::String
            }

            $res = Get-UpdatedUserPath -CurrentPath ([string]$rawPath) -BinDir $BinDir
            if (-not $res.Changed) {
                return [pscustomobject]@{
                    Status         = 'unchanged'
                    ValueKind      = $valueKind.ToString()
                    ExternalChange = $false
                }
            }

            $envKey.SetValue('Path', $res.NewPath, $valueKind)
            $envKey.Flush()

            # Post-write verification to detect conflicting external concurrent edits (CT1-16)
            $externalChange = $false
            $verifyRaw = [string]$envKey.GetValue('Path', $null, [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
            if ($verifyRaw -cne $res.NewPath) {
                $verifyParts = @($verifyRaw.Split(';') | Where-Object { -not [string]::IsNullOrWhiteSpace($_) })
                $normBin = $BinDir.TrimEnd('\')
                $stillPresent = $false
                foreach ($vp in $verifyParts) {
                    if ($vp.TrimEnd('\').Equals($normBin, [System.StringComparison]::OrdinalIgnoreCase)) {
                        $stillPresent = $true
                        break
                    }
                }
                if (-not $stillPresent) {
                    Fail "User PATH was concurrently modified by an external process and '$BinDir' was overwritten; re-add '$BinDir' manually."
                }
                $externalChange = $true
                Write-WarnLine "User PATH changed externally while adding '$BinDir' (entry is present, but verify User PATH manually)."
            }
        } finally {
            $envKey.Dispose()
        }

        if (-not $SkipBroadcast) {
            Send-EnvironmentChangeBroadcast
        }
        return [pscustomobject]@{
            Status         = 'updated'
            ValueKind      = $valueKind.ToString()
            ExternalChange = $externalChange
        }
    } finally {
        if ($acquired) {
            try { $mutex.ReleaseMutex() } catch {}
        }
        $mutex.Dispose()
    }
}

function Write-InstallSummary {
    param(
        [string]$InstalledVersion,
        [string]$ResolvedPrefix
    )
    $binDir = Join-Path $ResolvedPrefix 'bin'
    $exePath = Join-Path $ResolvedPrefix 'bin\specbank.exe'
    $dllPath = Join-Path $ResolvedPrefix 'lib\specbank_ffi.dll'
    $pySdkDir = Join-Path $ResolvedPrefix 'sdk\python'
    $nodeSdkPath = Join-Path $ResolvedPrefix 'sdk\node\specbank.mjs'
    $stateExample = Join-Path $ResolvedPrefix 'state'

    $qBin = Format-PsSingleQuoted $binDir
    $qExe = Format-PsSingleQuoted $exePath
    $qDll = Format-PsSingleQuoted $dllPath
    $qPy = Format-PsSingleQuoted $pySdkDir
    $qState = Format-PsSingleQuoted $stateExample

    $binHasSemi = $binDir.Contains(';')
    $pyHasSemi = $pySdkDir.Contains(';')

    Write-Output ''
    Write-Info "installed $InstalledVersion to $ResolvedPrefix"
    Write-Output ''
    Write-Output 'Plain paths (for CMD or other tools):'
    Write-Output "  Prefix:       $ResolvedPrefix"
    Write-Output "  CLI binary:   $exePath"
    Write-Output "  FFI library:  $dllPath"
    Write-Output "  Python SDK:   $pySdkDir"
    Write-Output "  Node ESM SDK: $nodeSdkPath"
    Write-Output ''
    Write-Output 'Next steps (PowerShell, session-only; pass -AddToUserPath to persist User PATH):'
    if ($binHasSemi) {
        # Suppress PATH list assignment when prefix contains ';' (Windows PATH delimiter) (CT1-18)
        Write-Output '  1. Prefix contains ";" (Windows PATH separator); invoke directly or set SPECBANK_BIN:'
        Write-Output "       `$env:SPECBANK_BIN = $qExe"
        Write-Output "       `$env:SPECBANK_FFI_DLL = $qDll"
    } else {
        Write-Output '  1. Add SpecBank to PATH for this session:'
        Write-Output "       `$env:Path = $qBin + ';' + `$env:Path"
    }
    if ($pyHasSemi) {
        # Suppress PYTHONPATH list assignment when prefix contains ';' (CT1-18)
        Write-Output '  2. Optional Python SDK (prefix contains ";" so avoid PYTHONPATH; pass path as one argument):'
        Write-Output "       python -c 'import sys; sys.path.insert(0, sys.argv[1]); import specbank; print(specbank.__file__)' $qPy"
        Write-Output "       `$env:SPECBANK_BIN = $qExe"
        Write-Output "       `$env:SPECBANK_FFI_DLL = $qDll"
    } else {
        Write-Output '  2. Optional Python SDK (preserves existing PYTHONPATH):'
        Write-Output "       `$env:PYTHONPATH = if (`$env:PYTHONPATH) { $qPy + ';' + `$env:PYTHONPATH } else { $qPy }"
        Write-Output "       `$env:SPECBANK_BIN = $qExe"
        Write-Output "       `$env:SPECBANK_FFI_DLL = $qDll"
    }
    Write-Output '  3. Quick version check (needs no compiler):'
    Write-Output "       & $qExe --version"
    Write-Output '  4. Example read-only status/eval against an existing state directory:'
    Write-Output "       & $qExe --state $qState --json status"
    Write-Output ''
    Write-Output 'Note: Version check needs no compiler. Evaluating without LLVM requires an existing compatible state;'
    Write-Output '      `init`/`build`/`heal` require LLVM Clang 20+ and `wasm-ld`.'
    Write-Output '      Python/Node SDK examples need Python 3.10+ / Node 22+.'
    Write-Output '      SHA256SUMS.txt is fetched from the same GitHub Release; for independent provenance verification,'
    Write-Output '      check the release attestation with `gh attestation verify`.'
}

function Invoke-SpecBankInstall {
    [CmdletBinding()]
    param(
        [bool]$VersionExplicit = $script:VersionWasBound,
        [bool]$PrefixExplicit = $script:PrefixWasBound,
        [string]$PathRegistrySubKey = 'Environment'
    )
    $script:LastInstallExitCode = 0
    if ($Help) {
        Show-Usage
        return
    }

    Assert-WindowsX64

    # Validate explicit blank -Version BEFORE any network or filesystem work (CT1-10)
    if ($VersionExplicit) {
        if ([string]::IsNullOrWhiteSpace($Version)) {
            Fail '-Version was explicitly provided as empty/whitespace; omit -Version to install the latest release.'
        }
        $preValidatedTag = Resolve-NormalizedTag -RawTag $Version
    } elseif ($null -ne $Version -and $Version.Length -gt 0) {
        if ([string]::IsNullOrWhiteSpace($Version)) {
            Fail 'SPECBANK_VERSION is whitespace-only; unset it or pass a valid -Version.'
        }
        $preValidatedTag = Resolve-NormalizedTag -RawTag $Version
    } else {
        $preValidatedTag = $null
    }

    $resolvedPrefix = Resolve-SafePrefix -RawPrefix $Prefix -ExplicitlyBound $PrefixExplicit
    $binDir = Join-Path $resolvedPrefix 'bin'
    if ($AddToUserPath -and ($binDir.Contains(';') -or $binDir -match '[\x00-\x1F]')) {
        Fail "cannot use -AddToUserPath with -Prefix '$resolvedPrefix' because '$binDir' contains ';' or control characters."
    }

    # Pre-flight ownership check BEFORE any network call or filesystem mutation (I01)
    $null = Assert-PrefixOwnership -TargetPrefix $resolvedPrefix

    $tempDir = $null
    Enable-Tls12
    try {
        if ($null -eq $preValidatedTag) {
            Write-Info "resolving latest release from $($script:RepoUrl)..."
            $resolvedTag = Resolve-LatestTag
        } else {
            $resolvedTag = $preValidatedTag
        }

        $expectedRoot = "specbank-$resolvedTag-$($script:TargetTriple)"
        $archiveName = "$expectedRoot.zip"
        $baseUrl = "$($script:RepoUrl)/releases/download/$resolvedTag"

        $tempDir = Join-Path ([System.IO.Path]::GetTempPath()) ('specbank-install-' + [guid]::NewGuid().ToString('N'))
        [System.IO.Directory]::CreateDirectory($tempDir) | Out-Null

        $archivePath = Join-Path $tempDir $archiveName
        $sumsPath = Join-Path $tempDir 'SHA256SUMS.txt'
        $stageDir = Join-Path $tempDir 'stage'

        Write-Info "downloading $archiveName and SHA256SUMS.txt ($resolvedTag)..."
        Invoke-HttpsDownload -Url "$baseUrl/SHA256SUMS.txt" -DestinationPath $sumsPath -MaxBytes $script:MaxChecksumsBytes
        Invoke-HttpsDownload -Url "$baseUrl/$archiveName" -DestinationPath $archivePath -MaxBytes $script:MaxArchiveBytes

        # Single-open FileShare.Read handle: hash -> rewind -> extract with zero TOCTOU window
        $archiveStream = [System.IO.FileStream]::new(
            $archivePath,
            [System.IO.FileMode]::Open,
            [System.IO.FileAccess]::Read,
            [System.IO.FileShare]::Read
        )
        try {
            Assert-ArchiveSha256 -SumsPath $sumsPath -ArchivePath $archivePath -ArchiveName $archiveName -ArchiveStream $archiveStream
            $archiveStream.Position = 0
            Expand-VerifiedZip -ArchivePath $archivePath -ExpectedRoot $expectedRoot -StageDir $stageDir -ArchiveStream $archiveStream
        } finally {
            $archiveStream.Dispose()
        }

        $extractedRoot = Join-Path $stageDir $expectedRoot
        $stagedExe = Join-Path $extractedRoot 'bin\specbank.exe'
        $null = Assert-SpecBankVersion -BinaryPath $stagedExe -ExpectedTag $resolvedTag

        $installedVer = Install-ManagedPayload -ExtractedRoot $extractedRoot -TargetPrefix $resolvedPrefix -ExpectedTag $resolvedTag

        # Print committed installation location and direct invocation instructions FIRST (CT1-15)
        Write-InstallSummary -InstalledVersion $installedVer -ResolvedPrefix $resolvedPrefix

        if ($script:PostCommitCleanupWarnings.Count -gt 0) {
            Write-WarnLine "$installedVer IS committed and active at '$resolvedPrefix', but post-commit cleanup left temporary item(s) behind (remove manually; do NOT re-run activation):"
            foreach ($cw in $script:PostCommitCleanupWarnings) {
                Write-WarnLine "  $cw"
            }
        }

        # Handle optional User PATH persistence separately so failure never hides a committed install (CT1-15)
        if ($AddToUserPath) {
            try {
                $pathResult = Add-BinToUserPath -BinDir $binDir -RegistrySubKey $PathRegistrySubKey
                if ($null -ne $pathResult) {
                    if ($pathResult.Status -eq 'unchanged') {
                        Write-Info "$binDir is already present in User PATH"
                    } elseif ($pathResult.Status -eq 'updated' -and -not $pathResult.ExternalChange) {
                        Write-Info "added $binDir to User PATH (preserved $($pathResult.ValueKind); restart terminals to pick up changes)"
                    }
                }
            } catch {
                $exePath = Join-Path $resolvedPrefix 'bin\specbank.exe'
                Write-WarnLine "PARTIAL RESULT: $installedVer IS installed and ready at '$resolvedPrefix' (direct CLI: '$exePath'), but updating User PATH failed: $($_.Exception.Message)"
                Write-WarnLine 'Use the direct invocation commands printed above or add the bin directory to User PATH manually.'
                $script:LastInstallExitCode = 3
                return
            }
        }
        return
    } finally {
        Restore-TlsSettings
        if ($null -ne $tempDir -and (Test-PathOrLinkExists -LiteralPath $tempDir)) {
            try {
                Assert-TreeReparseFree -LiteralPath $tempDir -Context 'temp directory'
                Remove-Item -LiteralPath $tempDir -Recurse -Force -ErrorAction SilentlyContinue
            } catch {
                # Retain temp directory if reparse-free status cannot be proven
            }
        }
    }
}

if ($MyInvocation.InvocationName -ne '.') {
    Invoke-SpecBankInstall
    if ($script:LastInstallExitCode -ne 0) {
        exit $script:LastInstallExitCode
    }
}
