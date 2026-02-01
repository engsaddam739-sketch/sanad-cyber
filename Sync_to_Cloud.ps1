# Sanad Cyber - One-Click Sync & Auto-Deploy
# Run this script whenever you want to update the live website.

$repoUrl = "https://github.com/engsaddam739-sketch/sanad-cyber.git"

Write-Host "`n>>> Sanad Cyber: Automated Sync Active <<<" -ForegroundColor Cyan

# 1. Check for Git
if (!(Get-Command git -ErrorAction SilentlyContinue)) {
    Write-Host "[ERROR] Git is not installed on this machine." -ForegroundColor Red
    Write-Host "Please install Git from: https://git-scm.com/downloads" -ForegroundColor Yellow
    exit
}

# 2. Sync Process
Write-Host "[1/3] Preparing files..." -ForegroundColor Gray
if (!(Test-Path .git)) {
    git init
    git remote add origin $repoUrl
}

git add .
git commit -m "Automated Update: $(Get-Date -Format 'yyyy-MM-dd HH:mm')"

Write-Host "[2/3] Uploading to GitHub..." -ForegroundColor Gray
git push -u origin master --force

Write-Host "`n[SUCCESS] Code is now on GitHub!" -ForegroundColor Green
Write-Host "Your Render link will update automatically in ~2 minutes." -ForegroundColor Cyan
Write-Host "---------------------------------------------------"
