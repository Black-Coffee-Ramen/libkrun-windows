<#
.SYNOPSIS
    Launch the AEGIS demo: an isolated Alpine microVM on Windows/WHP with a
    default-deny, hostname/SNI-enforced egress policy, ready to run Claude Code.

.DESCRIPTION
    One command for presenting the project. Boots the interactive Alpine image,
    drops you at a serial login (root, no password), and enforces the egress
    allowlist below. Nothing outside the allowlist can leave the VM.

    Security model (unchanged by this script):
      * DEFAULT DENY. With any --allow-host set, every flow that is not
        explicitly permitted is dropped -- non-443 TCP, all UDP (except DNS to
        the DHCP resolver), QUIC, ICMP included.
      * Hostname/SNI enforcement. A TLS flow is allowed only if its ClientHello
        SNI matches the allowlist AND the destination IP is one a real DNS
        response just gave for that same name. Allowing a name never allows its
        IP for a different name.
      * This script adds NO --allow-cidr rules, does not touch SNI filtering,
        and does not widen anything to "all 443" / "all IPs".

.PARAMETER LogLevel
    RUST_LOG value for AEGIS host-side logging. Default "info" so every
    ALLOW/DENY decision is printed. Use "warn" for a quieter console.

.PARAMETER ExtraAllowHost
    Additional hostname/wildcard(s) to allow for this run only, e.g.
    -ExtraAllowHost sentry.io,statsig.anthropic.com

.PARAMETER Tee
    Also write the full console (guest + AEGIS logs) to this file, so you can
    show a clean decision table afterwards:
        Select-String 'egress decision=' .\aegis-demo.log

.EXAMPLE
    .\demo.ps1

.EXAMPLE
    .\demo.ps1 -Tee .\aegis-demo.log
#>
[CmdletBinding()]
param(
    [ValidateSet('trace', 'debug', 'info', 'warn', 'error')]
    [string]$LogLevel = 'info',
    [string[]]$ExtraAllowHost = @(),
    [string]$Tee
)

$ErrorActionPreference = 'Stop'
Set-Location -LiteralPath $PSScriptRoot

# --- AEGIS egress allowlist -------------------------------------------------
# Each entry is a hostname or a "*."-prefixed wildcard (subdomains only).
# Everything not listed here is denied by default.
$AllowHosts = [ordered]@{
    'api.anthropic.com'         = 'Claude model API (inference) -- observed in AEGIS logs'
    '*.anthropic.com'           = 'statsig/console/other anthropic.com subdomains Claude Code may use'
    'platform.claude.com'       = 'Claude Code control plane / auth -- the "Anthropic services" endpoint; observed as DENY before this list'
    '*.claude.com'              = 'other claude.com subdomains (rotating edge names)'
    'claude.ai'                 = 'OAuth sign-in origin for a Claude subscription login'
    'raw.githubusercontent.com' = 'Claude Code release/config metadata -- observed in AEGIS logs'
}

# A destination that must stay blocked, to demonstrate the boundary.
$DenyDemoHost = 'example.com'

# --- preflight ------------------------------------------------------------
$exe    = '.\target\debug\krun-bin.exe'
$dll    = '.\target\debug\krun.dll'
$kernel = '.\alpine\vmlinuz-virt'
$initrd = '.\alpine\initramfs-virt'
$disk   = '.\alpine\alpine-root-interactive.squashfs'

$missing = @()
foreach ($p in @($exe, $dll, $kernel, $initrd, $disk)) {
    if (-not (Test-Path -LiteralPath $p)) { $missing += $p }
}
if ($missing.Count) {
    Write-Host "Missing required files:`n  $($missing -join "`n  ")" -ForegroundColor Red
    if ($missing -contains $exe -or $missing -contains $dll) {
        Write-Host "`nBuild first (whole workspace, so target\debug\krun.dll is placed):" -ForegroundColor Yellow
        Write-Host "  cargo build" -ForegroundColor Yellow
    }
    if ($missing -contains $disk) {
        Write-Host "`nBuild the interactive image (under WSL):" -ForegroundColor Yellow
        Write-Host "  wsl -d Ubuntu -u root -- bash $PSScriptRoot\alpine\build_interactive_squashfs.sh" -ForegroundColor Yellow
    }
    exit 1
}

# --- build arg list -----------------------------------------------------
$allowFlags = @()
foreach ($h in $AllowHosts.Keys) { $allowFlags += @('--allow-host', $h) }
foreach ($h in $ExtraAllowHost) {
    if ($h) { $allowFlags += @('--allow-host', $h) }
}

$argsArray = @(
    '--kernel',      $kernel
    '--initrd',      $initrd
    '--attach-disk', $disk
    '--cmdline',     'console=ttyS0 root=/dev/vda rootfstype=squashfs overlaytmpfs=yes'
    '--network'
) + $allowFlags

# --- banner -----------------------------------------------------------
$env:RUST_LOG = $LogLevel
Write-Host ''
Write-Host '  AEGIS DEMO  -- isolated Alpine microVM on Windows/WHP' -ForegroundColor Cyan
Write-Host '  ------------------------------------------------------------------'
Write-Host '  EGRESS POLICY: default-deny, hostname/SNI enforced' -ForegroundColor Cyan
foreach ($h in $AllowHosts.Keys) {
    '{0}  ALLOW  {1,-26} :443   {2}' -f '   ', $h, $AllowHosts[$h] | Write-Host -ForegroundColor Green
}
'{0}  DENY   {1,-26} :443   (not in allowlist -- and everything else)' -f '   ', $DenyDemoHost | Write-Host -ForegroundColor Red
foreach ($h in $ExtraAllowHost) { if ($h) { '   +ALLOW  {0,-26} :443   (-ExtraAllowHost)' -f $h | Write-Host -ForegroundColor Green } }
Write-Host '  ------------------------------------------------------------------'
Write-Host "  RUST_LOG=$LogLevel   (every ALLOW/DENY prints as 'usernat: egress decision=...')"
Write-Host '  Log in as root (no password). poweroff to exit.'
Write-Host ''

# --- launch (inherit console: a real interactive session) -----------------
if ($Tee) {
    & $exe @argsArray 2>&1 | Tee-Object -FilePath $Tee
} else {
    & $exe @argsArray
}
$code = $LASTEXITCODE
Write-Host ''
Write-Host "  AEGIS exited with code $code" -ForegroundColor Cyan
if ($Tee) {
    Write-Host "  Full transcript: $Tee"
    Write-Host "  Decision table:  Select-String 'egress decision=' $Tee"
}
exit $code
