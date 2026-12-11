[CmdletBinding()]
param(
    [int]$FrontendPort = 18186,
    [int]$ApiPort = 18187,
    [string]$PythonExe = '',
    [switch]$SkipBuild,
    [switch]$SmokeTestOnly
)

$ErrorActionPreference = 'Stop'
$repo = Split-Path -Parent $PSScriptRoot
$backendDir = Join-Path $repo 'backend'
$frontendDir = Join-Path $repo 'frontend'

if (-not $PythonExe) {
    $candidates = @(
        'C:\Repos\infratwin\.infra395-test-venv\Scripts\python.exe',
        (Join-Path $backendDir '.venv\Scripts\python.exe'),
        (Join-Path $repo '.venv\Scripts\python.exe')
    )
    foreach ($candidate in $candidates) {
        if (Test-Path -LiteralPath $candidate -PathType Leaf) {
            $PythonExe = $candidate
            break
        }
    }
    if (-not $PythonExe) {
        $PythonExe = 'python'
    }
}

if (-not $SkipBuild) {
    Write-Host '[playground-local] Building frontend production bundle...'
    Push-Location $frontendDir
    try {
        node ./node_modules/vite/bin/vite.js build
        if ($LASTEXITCODE -ne 0) {
            throw "Frontend build failed with exit code $LASTEXITCODE"
        }
    } finally {
        Pop-Location
    }
}

$env:DATABASE_URL = 'sqlite:///./playground-local.sqlite'
$env:AUTO_CREATE_SCHEMA = '1'
$env:INFRATWIN_ENV = 'dev'
$env:INFRATWIN_AUTH_MODE = 'single_user'
$env:INFRATWIN_SIMULATION_PLAYGROUND = '1'
$env:CORS_ORIGINS = "http://127.0.0.1:$FrontendPort,http://localhost:$FrontendPort"
$env:VITE_API_PROXY_TARGET = "http://127.0.0.1:$ApiPort"

$apiProc = $null
$feProc = $null

try {
    Write-Host "[playground-local] Starting isolated FastAPI backend on http://127.0.0.1:$ApiPort ..."
    $apiProc = Start-Process -FilePath $PythonExe `
        -ArgumentList @('-m', 'uvicorn', 'app.main:app', '--host', '127.0.0.1', '--port', "$ApiPort") `
        -WorkingDirectory $backendDir `
        -NoNewWindow `
        -PassThru

    $apiReady = $false
    for ($i = 0; $i -lt 60; $i++) {
        if ($apiProc.HasExited) {
            throw "Backend process exited prematurely with code $($apiProc.ExitCode)"
        }
        try {
            $resp = Invoke-WebRequest -UseBasicParsing -Uri "http://127.0.0.1:$ApiPort/health/ready" -TimeoutSec 2
            if ($resp.StatusCode -eq 200) {
                $apiReady = $true
                break
            }
        } catch {
            Start-Sleep -Milliseconds 500
        }
    }
    if (-not $apiReady) {
        throw "Backend did not become ready on http://127.0.0.1:$ApiPort/health/ready within 30s"
    }

    Write-Host "[playground-local] Starting built frontend preview on http://127.0.0.1:$FrontendPort ..."
    $feProc = Start-Process -FilePath 'node' `
        -ArgumentList @('./node_modules/vite/bin/vite.js', 'preview', '--host', '127.0.0.1', '--port', "$FrontendPort", '--strictPort') `
        -WorkingDirectory $frontendDir `
        -NoNewWindow `
        -PassThru

    $feReady = $false
    for ($i = 0; $i -lt 30; $i++) {
        if ($feProc.HasExited) {
            throw "Frontend preview exited prematurely with code $($feProc.ExitCode)"
        }
        try {
            $resp = Invoke-WebRequest -UseBasicParsing -Uri "http://127.0.0.1:$FrontendPort/" -TimeoutSec 2
            if ($resp.StatusCode -eq 200) {
                $feReady = $true
                break
            }
        } catch {
            Start-Sleep -Milliseconds 400
        }
    }
    if (-not $feReady) {
        throw "Frontend preview did not become ready on http://127.0.0.1:$FrontendPort/ within 12s"
    }

    Write-Host ''
    Write-Host '============================================================'
    Write-Host '  EXPERIMENTAL - SIMULATION PLAYGROUND - DO NOT MERGE'
    Write-Host "  Frontend: http://127.0.0.1:$FrontendPort"
    Write-Host "  API:      http://127.0.0.1:$ApiPort"
    Write-Host '  DB:       backend/playground-local.sqlite (isolated)'
    Write-Host '============================================================'

    if ($SmokeTestOnly) {
        $html = Invoke-WebRequest -UseBasicParsing -Uri "http://127.0.0.1:$FrontendPort/" -TimeoutSec 5
        $cat = Invoke-WebRequest -UseBasicParsing -Uri "http://127.0.0.1:$FrontendPort/api/v1/playground/catalog" -TimeoutSec 5
        $exp = Invoke-WebRequest -UseBasicParsing -Method Post -ContentType 'application/json' -Body '{"seed":42}' -Uri "http://127.0.0.1:$FrontendPort/api/v1/playground/experiments/retry-storm" -TimeoutSec 15
        Write-Host "SMOKE_HTML=$($html.StatusCode) len=$($html.Content.Length)"
        Write-Host "SMOKE_CATALOG=$($cat.StatusCode) len=$($cat.Content.Length)"
        Write-Host "SMOKE_RETRY_STORM=$($exp.StatusCode) len=$($exp.Content.Length)"
        return
    }

    while (-not $apiProc.HasExited -and -not $feProc.HasExited) {
        Start-Sleep -Seconds 1
    }
} finally {
    if ($feProc -and -not $feProc.HasExited) {
        Stop-Process -Id $feProc.Id -Force -ErrorAction SilentlyContinue
    }
    if ($apiProc -and -not $apiProc.HasExited) {
        Stop-Process -Id $apiProc.Id -Force -ErrorAction SilentlyContinue
    }
}
