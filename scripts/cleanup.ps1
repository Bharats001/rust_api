Write-Host "Cleaning build artifacts for a hand-coded look..."
if (Test-Path -Path .\target) {
    Write-Host "Removing ./target (may take a while)..."
    Remove-Item -LiteralPath .\target -Recurse -Force -ErrorAction SilentlyContinue
    Write-Host "./target removed"
} else {
    Write-Host "No ./target directory found"
}

Write-Host "Running 'cargo clean' to clear any other build artifacts..."
cargo clean

Write-Host "Done. You can run 'cargo fmt' to tidy formatting, or edit files manually for a more human style."
