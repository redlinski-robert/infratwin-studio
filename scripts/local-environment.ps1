[CmdletBinding()]
param(
    [Parameter(Mandatory)]
    [ValidateSet('dev', 'staging')]
    [string]$Profile,

    [Parameter(Mandatory)]
    [ValidateSet('config', 'start', 'stop', 'status', 'certificate')]
    [string]$Action,

    [switch]$WithLegacyNeo4j
)

$ErrorActionPreference = 'Stop'
$repo = Split-Path -Parent $PSScriptRoot
$site = "infratwin-$Profile.localhost"

if ($Profile -eq 'dev') {
    # The existing Compose project owns the local development database volumes.
    $project = 'infratwin'
    $envFile = Join-Path $repo '.env'
    $scheme = 'http'
    $port = 18084
    $target = 80
} else {
    $project = 'infratwin-staging'
    $envFile = Join-Path $repo '.env.staging'
    $scheme = 'https'
    $port = 18085
    $target = 443
}

if ($Action -eq 'start' -and $Profile -eq 'staging' -and -not (Test-Path -LiteralPath $envFile)) {
    $rng = [Security.Cryptography.RandomNumberGenerator]::Create()
    try {
        $keys = if ($WithLegacyNeo4j) {
            @('POSTGRES_PASSWORD', 'NEO4J_PASSWORD', 'INFRATWIN_SECRETS_KEY')
        } else {
            @('POSTGRES_PASSWORD', 'INFRATWIN_SECRETS_KEY')
        }
        $lines = foreach ($key in $keys) {
            $bytes = New-Object byte[] 32
            $rng.GetBytes($bytes)
            "$key=$([BitConverter]::ToString($bytes).Replace('-', '').ToLowerInvariant())"
        }
        New-Item -Path $envFile -ItemType File -Value (($lines -join "`n") + "`n") | Out-Null
    } finally {
        $rng.Dispose()
    }
}

if (-not (Test-Path -LiteralPath $envFile -PathType Leaf)) {
    throw "Missing $envFile. Set up DEV using .env.example or start STAGING to create its configuration."
}

if ($WithLegacyNeo4j -and ($Action -in @('start', 'config'))) {
    $hasNeo4jPassword = Select-String -LiteralPath $envFile -Pattern '^\s*NEO4J_PASSWORD\s*=\s*\S+' -Quiet
    if (-not $hasNeo4jPassword) {
        throw "NEO4J_PASSWORD must be configured in $envFile when using -WithLegacyNeo4j."
    }
}

$origin = "${scheme}://${site}:$port"
$composeArgs = @(
    'compose', '-p', $project, '--env-file', $envFile,
    '-f', (Join-Path $repo 'compose.yaml'), '-f', (Join-Path $repo 'compose.local.yaml')
)
# Include the legacy neo4j profile on stop/status too so previously started rollback containers are never left running.
if ($WithLegacyNeo4j -or ($Action -in @('stop', 'status'))) {
    $composeArgs += @('--profile', 'neo4j')
}
$variables = @{
    INFRATWIN_LOCAL_ORIGIN = $origin
    INFRATWIN_LOCAL_SITE = "${scheme}://$site"
    INFRATWIN_LOCAL_PORT = "$port"
    INFRATWIN_LOCAL_TARGET = "$target"
    GRAPH_ENGINE = if ($WithLegacyNeo4j) { 'neo4j' } else { 'pg_native' }
    POSTGRES_PASSWORD = $null
    NEO4J_PASSWORD = $null
    INFRATWIN_SECRETS_KEY = $null
    INFRATWIN_AUTH_MODE = $null
}
$previous = @{}

function Invoke-Compose {
    docker @composeArgs @args
    if ($LASTEXITCODE -ne 0) {
        throw "Docker Compose exited with code $LASTEXITCODE for $project."
    }
}

try {
    foreach ($key in $variables.Keys) {
        $previous[$key] = [Environment]::GetEnvironmentVariable($key, 'Process')
        if ($null -eq $variables[$key]) {
            Remove-Item -LiteralPath "Env:$key" -ErrorAction SilentlyContinue
        } else {
            [Environment]::SetEnvironmentVariable($key, $variables[$key], 'Process')
        }
    }
    switch ($Action) {
        'config' { Invoke-Compose config --quiet }
        'start' {
            Invoke-Compose up -d --build --wait --wait-timeout 180
            Write-Host $origin
        }
        'stop' { Invoke-Compose stop }
        'status' { Invoke-Compose ps --all }
        'certificate' {
            if ($Profile -ne 'staging') {
                throw 'The local CA is available for STAGING only.'
            }
            $certDir = Join-Path $repo 'secrets'
            New-Item -ItemType Directory -Path $certDir -Force | Out-Null
            $certificate = Join-Path $certDir 'infratwin-staging-root.crt'
            Invoke-Compose cp 'frontend:/data/caddy/pki/authorities/local/root.crt' $certificate
            Write-Host $certificate
        }
    }
} finally {
    foreach ($key in $previous.Keys) {
        if ($null -eq $previous[$key]) {
            Remove-Item -LiteralPath "Env:$key" -ErrorAction SilentlyContinue
        } else {
            [Environment]::SetEnvironmentVariable($key, $previous[$key], 'Process')
        }
    }
}
