# Build + tag + push the three lab images to Docker Hub.
# Usage:
#   powershell -File docker-push.ps1 -User yourdockerhubuser
# or set an env var:
#   $env:DOCKER_USER = "yourdockerhubuser"; powershell -File docker-push.ps1

param(
    [string]$User = $env:DOCKER_USER
)

if (-not $User) {
    Write-Host "Usage: powershell -File docker-push.ps1 -User <dockerhub-user>" -ForegroundColor Yellow
    Write-Host "  (or set `$env:DOCKER_USER)" -ForegroundColor Yellow
    exit 1
}

$ErrorActionPreference = 'Stop'

# name -> (build context, dockerfile path relative to repo root)
$images = @(
    @{ Name = 'netsec-xxe-app';     Ctx = 'xxe';     Dockerfile = 'xxe/Dockerfile' },
    @{ Name = 'netsec-xss-storage'; Ctx = 'xss/go';  Dockerfile = 'xss/go/Dockerfile' },
    @{ Name = 'netsec-xss-app';     Ctx = 'xss/bot'; Dockerfile = 'xss/bot/Dockerfile' }
)

foreach ($img in $images) {
    $tag = "$User/$($img.Name):latest"
    Write-Host "=== building $tag ===" -ForegroundColor Cyan
    docker build -t $tag -f $img.Dockerfile $img.Ctx
    if ($LASTEXITCODE -ne 0) { throw "build failed: $($img.Name)" }

    Write-Host "=== pushing $tag ===" -ForegroundColor Cyan
    docker push $tag
    if ($LASTEXITCODE -ne 0) { throw "push failed: $($img.Name)" }
}

Write-Host ""
Write-Host "Done. Docker Hub links to paste into REPORT.md:" -ForegroundColor Green
foreach ($img in $images) {
    Write-Host "  https://hub.docker.com/r/$User/$($img.Name)"
}
