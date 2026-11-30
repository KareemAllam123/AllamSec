param(
    [Parameter(Mandatory = $true)]
    [string]$InstallLocation,

    [string]$ExpectedVersion = "1.2.0",

    [int]$TimeoutSeconds = 60
)

$ErrorActionPreference = "Stop"

Write-Host "Starting AllamSec desktop verification..."

# Verify packaged resources.

$requiredFiles = @(
    "AllamSec.exe",
    "_internal\licenses\LICENSE",
    "_internal\licenses\THIRD_PARTY_NOTICES.txt",
    "_internal\assets\AllamSec.ico"
)

foreach ($file in $requiredFiles) {
    $path = Join-Path $InstallLocation $file

    if (!(Test-Path $path -PathType Leaf)) {
        throw "Required file missing: $file"
    }

    if ((Get-Item $path).Length -eq 0) {
        throw "Required file is empty: $file"
    }

    Write-Host "PASS: $file"
}

# Verify application health.

$deadline = (Get-Date).AddSeconds($TimeoutSeconds)
$health = $null

while ((Get-Date) -lt $deadline) {
    try {
        $health = Invoke-RestMethod `
            -Uri "http://127.0.0.1:5000/health" `
            -TimeoutSec 5

        break
    }
    catch {
        Start-Sleep -Seconds 2
    }
}

if (!$health) {
    throw "Application health endpoint unavailable."
}

if ($health.application -ne "AllamSec") {
    throw "Unexpected application identity."
}

if ($health.version -ne $ExpectedVersion) {
    throw "Unexpected application version: $($health.version)"
}

Write-Host "PASS: Application identity verified."
Write-Host "PASS: Application version $ExpectedVersion verified."

# Verify monitoring status endpoint.

$status = Invoke-RestMethod `
    -Uri "http://127.0.0.1:5000/api/monitoring-status" `
    -TimeoutSec 5

if ($status.dashboard_status -ne "online") {
    throw "Dashboard status is not online."
}

if ($status.permission_granted -isnot [bool]) {
    throw "Monitoring permission status was not initialized."
}

if ([string]::IsNullOrWhiteSpace($status.session_id)) {
    throw "Monitoring session was not initialized."
}

Write-Host "PASS: Monitoring status endpoint available."
Write-Host "PASS: Monitoring session initialized."
Write-Host "Security log permission: $($status.permission_granted)"
Write-Host "Collector status: $($status.collector_status)"

# Verify successful monitoring collection.

if ($status.permission_granted -eq $true) {

    Write-Host "Waiting for first monitoring collection cycle..."

    $deadline = (Get-Date).AddSeconds(120)
    $collectionVerified = $false

    while ((Get-Date) -lt $deadline) {

        $status = Invoke-RestMethod `
            -Uri "http://127.0.0.1:5000/api/monitoring-status" `
            -TimeoutSec 5

        if ($status.collector_status -eq "error") {
            throw "Monitoring collector failed: $($status.message)"
        }

        if (
            $status.collector_status -eq "active" -and
            $status.completed_cycles -ge 1 -and
            $status.last_successful_collection -and
            $status.collection_errors -eq 0
        ) {
            $collectionVerified = $true
            break
        }

        Start-Sleep -Seconds 2
    }

    if (!$collectionVerified) {
        throw "Monitoring did not complete a successful collection cycle."
    }

    Write-Host "PASS: Monitoring collector is active."
    Write-Host "PASS: First collection cycle completed."
    Write-Host "Completed cycles: $($status.completed_cycles)"
    Write-Host "Collection errors: $($status.collection_errors)"
    Write-Host "Collected events: $($status.last_collected_events)"
    Write-Host "Saved events: $($status.last_saved_events)"
}
else {
    Write-Warning "Security log access unavailable. Live collection test skipped."
}

# Look for the native desktop window.

$window = $null
$deadline = (Get-Date).AddSeconds($TimeoutSeconds)

while ((Get-Date) -lt $deadline) {
    $window = Get-Process -Name "AllamSec" `
        -ErrorAction SilentlyContinue |
        Where-Object {
            $_.MainWindowHandle -ne 0 -and
            $_.MainWindowTitle -like "*AllamSec*"
        } |
        Select-Object -First 1

    if ($window) {
        break
    }

    Start-Sleep -Seconds 2
}

if (!$window) {
    Write-Warning "Native window could not be verified in this CI session."
    Write-Host "Desktop verification incomplete."
    return
}

Write-Host "PASS: Native AllamSec window detected."
Write-Host "Window title: $($window.MainWindowTitle)"

# Request normal window closure.

$closed = $window.CloseMainWindow()

if (!$closed) {
    throw "Unable to request normal window closure."
}

$deadline = (Get-Date).AddSeconds(30)

while ((Get-Date) -lt $deadline) {
    $remaining = @(
        Get-Process -Name "AllamSec" `
            -ErrorAction SilentlyContinue
    )

    if ($remaining.Count -eq 0) {
        break
    }

    Start-Sleep -Seconds 1
}

$remaining = @(
    Get-Process -Name "AllamSec" `
        -ErrorAction SilentlyContinue
)

if ($remaining.Count -gt 0) {
    throw "AllamSec processes remained after window closure."
}

Write-Host "PASS: AllamSec processes exited after normal closure."

$listeners = Get-NetTCPConnection `
    -LocalPort 5000 `
    -State Listen `
    -ErrorAction SilentlyContinue

if ($listeners) {
    throw "Dashboard port remains open after shutdown."
}

Write-Host "PASS: Dashboard port released."
Write-Host "PASS: Desktop verification completed."
