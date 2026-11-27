
# NOC-SSH-Bot validation
# Windows PowerShell 5.1
# Read-only: no source edits, build, commit, or network access.

$ErrorActionPreference = "Stop"


function Invoke-NativeCommand {
    param(
        [Parameter(Mandatory = $true)]
        [string]$Name,

        [Parameter(Mandatory = $true)]
        [string]$Command,

        [string[]]$Arguments = @()
    )

    Write-Host ""
    Write-Host ">>> $Name" -ForegroundColor Cyan

    # PowerShell 5.1 can treat native stderr as ErrorRecord.
    # Temporarily use Continue so warnings do not terminate execution.
    $previousPreference = $ErrorActionPreference

    try {
        $ErrorActionPreference = "Continue"

        $output = & $Command @Arguments 2>&1
        $code = $LASTEXITCODE
    }
    finally {
        $ErrorActionPreference = $previousPreference
    }

    if ($null -ne $output) {
        $output | ForEach-Object { Write-Host $_ }
    }

    if ($code -ne 0) {
        throw "$Name gagal. Exit code: $code"
    }
}

try {
    if ([string]::IsNullOrWhiteSpace($PSScriptRoot)) {
        throw "Script harus dijalankan sebagai file .ps1."
    }

    $projectRoot = [System.IO.Path]::GetFullPath($PSScriptRoot)
    Set-Location $projectRoot

    Write-Host "NOC-SSH-Bot validation" -ForegroundColor Green
    Write-Host "Project: $projectRoot"

    # Verify repository root.
    $repoRoot = (& git rev-parse --show-toplevel 2>&1 | Out-String).Trim()
    if ($LASTEXITCODE -ne 0) {
        throw "Direktori bukan repository Git yang valid."
    }

    if ([System.IO.Path]::GetFullPath($repoRoot).TrimEnd('\') -ne
        $projectRoot.TrimEnd('\')) {
        throw "Script tidak berada di root repository."
    }

    # Verify branch.
    $branch = (& git branch --show-current 2>&1 | Out-String).Trim()
    if ($LASTEXITCODE -ne 0) {
        throw "Tidak dapat membaca branch Git."
    }

    Write-Host "Branch: $branch"

    if ($branch -ne "noc-adoption") {
        throw "Branch harus noc-adoption."
    }

    Invoke-NativeCommand "Go version" "go" @("version")

    # gofmt check.
    Write-Host ""
    Write-Host ">>> gofmt -l ." -ForegroundColor Cyan

    $formatOutput = @(gofmt -l . 2>&1)
    $formatCode = $LASTEXITCODE

    if ($formatCode -ne 0) {
        throw "gofmt gagal. Exit code: $formatCode"
    }

    if ($formatOutput.Count -gt 0) {
        $formatOutput | ForEach-Object { Write-Host $_ }
        throw "Ada file Go yang belum diformat."
    }

    Write-Host "GOFMT: PASS" -ForegroundColor Green

    # Static analysis.
    Invoke-NativeCommand "go vet ./..." "go" @("vet", "./...")
    Write-Host "GO VET: PASS" -ForegroundColor Green

    # Unit tests.
    Invoke-NativeCommand "go test -count=1 ./..." "go" @("test", "-count=1", "./...")
    Write-Host "GO TEST: PASS" -ForegroundColor Green

    # Tracked-file whitespace check.
    Invoke-NativeCommand "git diff --check" "git" @("diff", "--check")
    Write-Host "GIT DIFF CHECK: PASS" -ForegroundColor Green

    # Read-only working tree status.
    Write-Host ""
    Write-Host ">>> git status --short" -ForegroundColor Cyan

    & git status --short
    if ($LASTEXITCODE -ne 0) {
        throw "git status gagal."
    }

    Write-Host ""
    Write-Host "VALIDATION: PASS" -ForegroundColor Green
    exit 0
}
catch {
    Write-Host ""
    Write-Host "VALIDATION: FAIL" -ForegroundColor Red
    Write-Host $_.Exception.Message -ForegroundColor Red
    exit 1
}
