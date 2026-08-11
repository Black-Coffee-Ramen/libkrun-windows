# build.ps1 - One-command build script
Write-Host "=========================================="
Write-Host "Building libkrun Windows WHP payload"
Write-Host "=========================================="

# Step 1: Assemble the payload
Write-Host "[1/3] Assembling payload..."
nasm -f bin payload.asm -o payload.bin
if ($LASTEXITCODE -ne 0) {
    Write-Host "ERROR: NASM assembly failed!" -ForegroundColor Red
    exit 1
}
Write-Host "      payload.bin created successfully"

# Step 2: Build libkrun
# `blk` is enabled so krun-bin can link against krun_add_disk/krun_set_root_disk_remount
# (needed for --disk). `net` likewise for krun_add_net_usernat (needed for --network),
# backed by an in-process userspace NAT on Windows.
Write-Host "[2/3] Building libkrun..."
cargo build -p libkrun --no-default-features --features blk,net
if ($LASTEXITCODE -ne 0) {
    Write-Host "ERROR: libkrun build failed!" -ForegroundColor Red
    exit 1
}
Write-Host "      libkrun built successfully"

# Step 3: Build krun-bin
Write-Host "[3/3] Building krun-bin..."
cargo build -p krun-bin --no-default-features
if ($LASTEXITCODE -ne 0) {
    Write-Host "ERROR: krun-bin build failed!" -ForegroundColor Red
    exit 1
}
Write-Host "      krun-bin built successfully"

Write-Host "=========================================="
Write-Host "Build complete!" -ForegroundColor Green
Write-Host "Run with: .\target\debug\krun-bin.exe"
Write-Host "=========================================="
