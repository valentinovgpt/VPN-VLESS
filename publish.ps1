$ErrorActionPreference = "Stop"
$RepoUrl = "https://github.com/valentinovgpt/VPN-VLESS.git"
$Root = Split-Path -Parent $MyInvocation.MyCommand.Path
Set-Location $Root

# The earlier archive may have created one extra nested project folder.
$Nested = Join-Path $Root "VLESS_Public_Aggregator"
if (Test-Path $Nested -PathType Container) {
    Write-Host "Found nested project folder. Moving project files to repository root..."
    Get-ChildItem -LiteralPath $Nested -Force | ForEach-Object {
        $dest = Join-Path $Root $_.Name
        if (Test-Path -LiteralPath $dest) {
            throw "Cannot safely move '$($_.Name)': destination already exists at '$dest'. Stop and inspect the folder."
        }
        Move-Item -LiteralPath $_.FullName -Destination $Root
    }
    Remove-Item -LiteralPath $Nested -Force
}

$Required = @("collector.py", "README.md", "config", ".github")
foreach ($item in $Required) {
    if (-not (Test-Path (Join-Path $Root $item))) {
        throw "Required project item missing: $item. No Git push was attempted."
    }
}

# Configure commit identity only for this repository if it is not already set.
$name = git config user.name
$email = git config user.email
if ([string]::IsNullOrWhiteSpace($name)) {
    $name = Read-Host "Enter your Git commit name"
    if ([string]::IsNullOrWhiteSpace($name)) { throw "Git name cannot be empty." }
    git config user.name $name
}
if ([string]::IsNullOrWhiteSpace($email)) {
    $email = Read-Host "Enter the email associated with your GitHub account"
    if ([string]::IsNullOrWhiteSpace($email)) { throw "Git email cannot be empty." }
    git config user.email $email
}

if (-not (Test-Path (Join-Path $Root ".git"))) {
    git init
}
git branch -M main
git add -A

$hasCommit = $true
git rev-parse --verify HEAD *> $null
if ($LASTEXITCODE -ne 0) { $hasCommit = $false }

if (-not $hasCommit) {
    git commit -m "Initial VLESS aggregator"
} else {
    git diff --cached --quiet
    if ($LASTEXITCODE -ne 0) {
        git commit -m "Fix VLESS aggregator project layout"
    } else {
        Write-Host "No new staged changes; existing commit will be pushed."
    }
}

$existingRemote = git remote get-url origin 2>$null
if ($LASTEXITCODE -eq 0) {
    git remote set-url origin $RepoUrl
} else {
    git remote add origin $RepoUrl
}

git push -u origin main
if ($LASTEXITCODE -ne 0) {
    throw "Push failed. Check GitHub authentication and repository permissions; local files and commit are preserved."
}
Write-Host ""
Write-Host "SUCCESS: project pushed to $RepoUrl" -ForegroundColor Green
Write-Host "Next: open GitHub -> Actions -> Update VLESS subscriptions -> Run workflow."
