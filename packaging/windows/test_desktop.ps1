param(
    [Parameter(Mandatory = $true)]
    [string]$InstallLocation,

    [string]$ExpectedVersion = "1.3.0",

    [int]$TimeoutSeconds = 60
)

$ErrorActionPreference = "Stop"

Write-Host "Starting AllamSec desktop verification..."

# Verify packaged resources.

$requiredFiles = @(
    "AllamSec.exe",
    "_internal\licenses\LICENSE",
    "_internal\licenses\THIRD_PARTY_NOTICES.txt",
    "_internal\assets\AllamSec.ico",
    "_internal\config.json",
    "_internal\dashboard\static\favicon.ico",
    "_internal\dashboard\static\vendor\chart.umd.js",
    "_internal\dashboard\static\js\analytics.js",
    "_internal\dashboard\static\js\event_filters.js",
    "_internal\dashboard\static\js\monitoring_health.js",
    "_internal\dashboard\templates\base.html",
    "_internal\dashboard\templates\analytics.html"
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

    if ($env:GITHUB_STEP_SUMMARY) {
        Add-Content -LiteralPath $env:GITHUB_STEP_SUMMARY `
            -Value "### Authentication collection: SKIPPED - Security log permission unavailable"
    }
}

# Verify independent network monitoring health.

Write-Host "Waiting for successful network monitoring..."

$networkDeadline = (Get-Date).AddSeconds(120)
$networkVerified = $false

while ((Get-Date) -lt $networkDeadline) {

    $networkStatus = Invoke-RestMethod `
        -Uri "http://127.0.0.1:5000/api/network-monitoring-status" `
        -TimeoutSec 5

    if ($networkStatus.dashboard_status -ne "online") {
        throw "Network dashboard status is not online."
    }

    if ($networkStatus.collector_status -in @("error", "failed", "stale")) {
        throw "Network collector entered an unhealthy state."
    }

    if ($networkStatus.failed_cycles -gt 0) {
        throw "Network collection failures detected."
    }

    if ($networkStatus.retention.failed_cleanups -gt 0) {
        throw "Network retention failures detected."
    }

    if (
        $networkStatus.collector_status -eq "active" -and
        $networkStatus.session_id -match '^[0-9a-f]{32}$' -and
        $networkStatus.process_id -gt 0 -and
        $networkStatus.completed_cycles -ge 1 -and
        $networkStatus.failed_cycles -eq 0 -and
        $networkStatus.consecutive_errors -eq 0 -and
        $networkStatus.last_successful_collection -and
        $networkStatus.is_stale -eq $false -and
        $null -ne $networkStatus.heartbeat_age_seconds -and
        $networkStatus.heartbeat_age_seconds -le
            $networkStatus.heartbeat_timeout_seconds -and
        $networkStatus.retention.completed_cleanups -ge 1 -and
        $networkStatus.retention.failed_cleanups -eq 0
    ) {
        $networkVerified = $true
        break
    }

    Start-Sleep -Seconds 2
}

if (!$networkVerified) {
    throw "Network monitoring verification timed out."
}

Write-Host "PASS: Network monitoring session initialized."
Write-Host "PASS: Network collector is active."
Write-Host "PASS: Network heartbeat is current."
Write-Host "PASS: Network collection completed successfully."
Write-Host "PASS: Automatic network retention completed."
Write-Host "Completed network cycles: $($networkStatus.completed_cycles)"
Write-Host "Failed network cycles: $($networkStatus.failed_cycles)"
Write-Host "Completed retention cleanups: $($networkStatus.retention.completed_cleanups)"
Write-Host "Failed retention cleanups: $($networkStatus.retention.failed_cleanups)"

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

    if ($env:GITHUB_STEP_SUMMARY) {
        Add-Content -LiteralPath $env:GITHUB_STEP_SUMMARY `
            -Value "### Desktop verification: INCOMPLETE - native window unavailable"
    }

    throw "Native window and graceful shutdown could not be verified."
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

if ($env:GITHUB_STEP_SUMMARY) {
    Add-Content -LiteralPath $env:GITHUB_STEP_SUMMARY `
        -Value "### Desktop verification: PASSED - native window, normal closure, process cleanup and port release"
}
