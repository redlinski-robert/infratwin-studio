[CmdletBinding()]
param(
    [Parameter(Mandatory)]
    [ValidateSet('config', 'start', 'stop', 'status', 'down-volumes')]
    [string]$Action
)

$ErrorActionPreference = 'Stop'
$repo = Split-Path -Parent $PSScriptRoot
$project = 'infratwin-sim-playground'
$envFile = Join-Path $repo '.env.playground'
$site = 'infratwin-playground.localhost'
$port = 18186
$apiPort = 18187
$origin = "http://${site}:$port,http://127.0.0.1:$port,http://localhost:$port,http://127.0.0.1:5186"

if ($Action -eq 'start' -and -not (Test-Path -LiteralPath $envFile)) {
    $rng = [Security.Cryptography.RandomNumberGenerator]::Create()
    try {
        $lines = foreach ($key in 'POSTGRES_PASSWORD', 'NEO4J_PASSWORD', 'INFRATWIN_SECRETS_KEY') {
            $bytes = New-Object byte[] 24
            $rng.GetBytes($bytes)
            "$key=$([BitConverter]::ToString($bytes).Replace('-', '').ToLowerInvariant())"
        }
        $lines += 'INFRATWIN_AUTH_MODE=single_user'
        $lines += 'INFRATWIN_ENV=dev'
        $lines += 'INFRATWIN_SIMULATION_PLAYGROUND=1'
        $lines += "INFRATWIN_PLAYGROUND_PORT=$port"
        $lines += "INFRATWIN_PLAYGROUND_API_PORT=$apiPort"
        New-Item -Path $envFile -ItemType File -Value (($lines -join "`n") + "`n") | Out-Null
    } finally {
        $rng.Dispose()
    }
}

if (-not (Test-Path -LiteralPath $envFile -PathType Leaf)) {
    throw "Missing $envFile. Copy .env.playground.example to .env.playground or run with -Action start."
}

$composeArgs = @(
    'compose', '-p', $project, '--env-file', $envFile,
    '-f', (Join-Path $repo 'compose.yaml'),
    '-f', (Join-Path $repo 'compose.playground.yaml')
)

$env:INFRATWIN_PLAYGROUND_ORIGIN = $origin
$env:INFRATWIN_PLAYGROUND_SITE = ':80'
$env:INFRATWIN_PLAYGROUND_PORT = "$port"
$env:INFRATWIN_PLAYGROUND_API_PORT = "$apiPort"

switch ($Action) {
    'config' { docker @composeArgs config --quiet }
    'start' {
        docker @composeArgs up -d --build --wait --wait-timeout 180
        Write-Host "EXPERIMENTAL - SIMULATION PLAYGROUND - DO NOT MERGE"
        Write-Host "Frontend: http://127.0.0.1:$port  (or http://${site}:$port)"
        Write-Host "API:      http://127.0.0.1:$apiPort"
    }
    'stop' { docker @composeArgs stop }
    'status' { docker @composeArgs ps --all }
    'down-volumes' { docker @composeArgs down -v }
}
if ($LASTEXITCODE -ne 0) {
    throw "Docker Compose exited with code $LASTEXITCODE for $project."
}
