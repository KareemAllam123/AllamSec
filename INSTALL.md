# Installing AllamSec

AllamSec is an open-source Windows security monitoring
and threat detection application that collects authentication
events and network connection metadata, analyzes suspicious
activity, and displays security information through a
dedicated desktop interface.

## System Requirements

### Microsoft Store Installation

- Windows 10 version 2004 or later, or Windows 11.
- Compatible x64 Windows computer.
- Microsoft Edge WebView2 Runtime.
- Appropriate Windows Security Event Log permissions
  for live monitoring.

Python does not need to be installed separately when
using the packaged application.

### Source Code Installation

- Windows 10 or Windows 11.
- Python 3.13 recommended.
- Microsoft Edge WebView2 Runtime.
- Internet access for installing dependencies.
- Appropriate Windows event-log permissions.

## Option 1: Microsoft Store (Recommended)

AllamSec is available through the Microsoft Store:

https://apps.microsoft.com/detail/9N3CGK033SNT

1. Open the AllamSec Microsoft Store listing.
2. Select Install or Get.
3. Wait for installation to complete.
4. Launch AllamSec from the Start menu.
5. Review the monitoring health dashboard.
6. Configure monitoring permissions if necessary.

The Microsoft Store provides application installation
and updates through its distribution system.

The available version may vary while updates undergo
Microsoft Store certification.

## Option 2: Standalone Windows Installer

Available Windows distribution packages can be found at:

https://github.com/KareemAllam123/AllamSec/releases

If a standalone installer is available:

1. Download the installer from the official release page.
2. Review the release information.
3. Run the installer if permitted by Windows security policies.
4. Follow the installation instructions.
5. Launch AllamSec from the Start menu.

Standalone Windows binaries may be unsigned and blocked
by Windows application-control policies.

Do not disable Windows Smart App Control, antivirus
software, or other security protections to install AllamSec.

Use the Microsoft Store or an authorized source installation
method instead.

## Option 3: Install from Source

Download the source code from GitHub Releases or clone
the repository using regular PowerShell:

```powershell
git clone https://github.com/KareemAllam123/AllamSec.git
cd AllamSec
```

Create a Python virtual environment:

```powershell
py -3.13 -m venv .venv
```

Install dependencies:

```powershell
.\.venv\Scripts\python.exe -m pip install --upgrade pip

.\.venv\Scripts\python.exe -m pip install -r requirements.txt
```

Initialize the database:

```powershell
.\.venv\Scripts\python.exe -c "from database.db_manager import initialize_database; initialize_database()"
```

These commands do not require activating the virtual
environment or changing PowerShell execution policies.

## Starting AllamSec

### Packaged Application

Launch AllamSec from the Windows Start menu.

### Source Installation

Open regular PowerShell inside the project directory:

```powershell
.\.venv\Scripts\python.exe start_allamsec.py
```

The launcher:

- Starts the local dashboard backend.
- Checks Windows Security Event Log access.
- Starts authentication monitoring when access is available.
- Starts network monitoring when enabled.
- Maintains network connection history and retention controls.
- Opens the dedicated AllamSec desktop window.
- Manages application background processes.

The dashboard remains available even when Windows
Security monitoring permissions are unavailable.

Network monitoring operates independently of Windows
Security Event Log access. Some process information
may be unavailable because of Windows access restrictions.

The application does not automatically request
administrator privileges.

## Configure Windows Monitoring Permissions

AllamSec supports non-administrator monitoring when
the current Windows account has the required
Security Event Log access.

If monitoring is inactive because of insufficient
permissions, the dashboard provides configuration
instructions.

### Step 1: Identify Your Windows Account

Open regular PowerShell:

```powershell
whoami
```

Copy the account name displayed.

### Step 2: Delegate Event Log Reading Permissions

Only perform this step on a computer you own or
are authorized to administer.

Open PowerShell as Administrator.

Run:

```powershell
Add-LocalGroupMember -SID "S-1-5-32-573" -Member "COMPUTER\Username"
```

Replace `COMPUTER\Username` with the account name
returned by the previous command.

This adds the account to the Windows Event Log
Readers group.

### Step 3: Refresh Windows Account Permissions

1. Close AllamSec.
2. Sign out of Windows.
3. Sign back in.
4. Launch AllamSec normally.

Restarting the computer also refreshes the account's
permissions.

### Step 4: Verify Monitoring

Review the monitoring health dashboard.

When monitoring is operational, the dashboard should
indicate that:

- The dashboard is online.
- Security Event Log access is granted.
- The collector is active after a successful collection.
- Collection cycles are completing.
- Collection errors are not increasing.

The first collection may take additional time depending
on the number of available Windows Security events.

### Permission Scope

Event Log Readers membership grants account-level
access to permitted Windows event logs.

This permission is not exclusive to AllamSec.

On managed computers, contact your system administrator
before changing Windows account permissions.

Some organizational security policies may prevent
delegated Security Event Log access.

### Remove Delegated Permissions

To remove membership specifically added for AllamSec,
open Administrator PowerShell and run:

```powershell
Remove-LocalGroupMember -SID "S-1-5-32-573" -Member "COMPUTER\Username"
```

Replace the account name with your Windows account.

Sign out and sign back in afterward.

Do not remove existing organizational permissions
without authorization.

## Application Configuration

AllamSec supports configurable monitoring and
detection settings.

| Setting | Default |
|---|---|
| Monitoring interval | 60 seconds |
| Maximum events per batch | 500 |
| Failed login threshold | 5 |
| Detection window | 60 seconds |
| Minimum notification severity | HIGH |
| Email notifications | Disabled |
| Dashboard host | 127.0.0.1 |
| Dashboard port | 5000 |
| Network monitoring | Enabled |
| Network collection interval | 10 seconds |
| Missing connection tolerance | 2 cycles |
| Maximum monitoring gap | 180 seconds |
| Network retention | 30 days |
| Maximum network observations | 500,000 |
| Maximum network snapshots | 200,000 |
| Maximum closed connection lifecycles | 100,000 |
| Network cleanup interval | 3,600 seconds |

Source installations use the project configuration file:

```text
config.json
```

Packaged installations use the application data directory
for writable configuration and monitoring data.

The dashboard host must remain 127.0.0.1.
Other dashboard host values are not supported.

Network monitoring can be disabled by setting
network_monitoring.enabled to false in config.json.

Older configurations without a network_monitoring
section use the default network settings.

Restart AllamSec after modifying its configuration.

## Application Data

Packaged installations use:

```text
%LOCALAPPDATA%\AllamSec
```

This directory may contain:

- Security event databases.
- Monitoring checkpoints.
- Application configuration.
- Runtime logs.
- Monitoring health information.
- Network connection observations.
- Network connection lifecycle records.
- Network collection snapshots.
- Network retention and recovery information.

To open this directory, press Windows + R and enter:

```text
%LOCALAPPDATA%\AllamSec
```

Security event data may contain sensitive authentication
and network information. Protect this directory from
unauthorized access.

Back up important application data before upgrading,
uninstalling, or manually deleting runtime files.

## Notifications

Email notifications are disabled by default.

AllamSec can generate notification previews without
sending actual emails.

Email delivery requires additional SMTP configuration.

Optional email notifications may transmit security
alert information to the configured email provider.

See [PRIVACY.md](PRIVACY.md) for additional information.

## Stopping AllamSec

Close the AllamSec desktop application window.

The launcher coordinates graceful shutdown of the
dashboard and monitoring processes that it started.

Monitoring checkpoints and stored database history
are preserved across normal application restarts.

Allow the application to close normally before
shutting down Windows or installing an update.

When running individual components manually, press
Ctrl+C in their respective PowerShell windows.

## Advanced: Starting Components Separately

These commands are primarily intended for development
and troubleshooting.

### Dashboard Only

```powershell
.\.venv\Scripts\python.exe -m dashboard.server
```

### Windows Monitor Only

```powershell
.\.venv\Scripts\python.exe -m app.monitor_launcher
```

The monitor requires appropriate Windows Security
Event Log access.

## Network Monitoring

Network monitoring collects local TCP and UDP connection
metadata rather than packet payloads.

Review the System page for network collector health,
successful collection cycles, and retention status.

Network observations do not independently establish
malicious activity.

## Offline Analytics

Dashboard charts use a locally bundled Chart.js library.
An internet connection is not required to render analytics
from locally stored data.

## Troubleshooting

### Application Does Not Open

- Verify that Microsoft Edge WebView2 Runtime is installed.
- Check whether another application is using the configured
  dashboard port.
- Review the application runtime logs.
- Confirm that Windows security policies permit the
  application to execute.

### Monitoring Is Inactive

Review the monitoring health dashboard.

If Security Event Log access is denied, follow the
documented permission configuration instructions.

If permissions were recently changed, sign out and
sign back in before restarting AllamSec.

### Monitoring Is Active but No New Events Appear

Windows Security events are collected periodically.

New events may not be available during every collection
cycle.

Verify that collection cycles are completing and that
the last successful collection time is updating.

AllamSec currently collects supported authentication
events 4624 and 4625.

### Network Monitoring Is Inactive

- Confirm network_monitoring.enabled is true.
- Restart AllamSec after configuration changes.
- Review the network monitoring health information.
- Review runtime logs for collection errors.
- Confirm another collector is not using the same database.

Do not disable Windows security protections to resolve
network monitoring problems.

### Dashboard Port Is Already in Use

The default dashboard port is 5000.

Use regular PowerShell to inspect the port:

```powershell
Get-NetTCPConnection -LocalPort 5000 -State Listen -ErrorAction SilentlyContinue
```

Close the application using the port if appropriate,
or configure AllamSec to use another available port.

Do not terminate unfamiliar system processes.

### Python Is Not Recognized

Install a supported Python version and ensure that
the Python launcher is available.

This troubleshooting step applies to source installations.

### Windows Blocks an Installer

Do not disable Windows security protections.

Use the Microsoft Store or another authorized
installation method.

### Runtime Logs

For packaged installations, inspect:

```text
%LOCALAPPDATA%\AllamSec\logs
```

Available logs may include:

- desktop.log
- dashboard.log
- monitor.log
- Additional network monitoring logs, when generated.

For source installations, inspect the project's logs
directory.

Review logs for errors before reporting an issue.

Remove sensitive information before sharing logs publicly.

## Uninstalling AllamSec

For Microsoft Store installations:

1. Open Windows Settings.
2. Navigate to Apps and Installed Apps.
3. Locate AllamSec.
4. Select Uninstall.

Standalone installations can also be removed using
their registered Windows uninstaller.

Review whether any application data remains after
uninstallation.

Do not delete security records that must be retained
under organizational or legal requirements.

Delegated Windows Event Log Readers membership is
managed separately from application installation.

## Security Notes

- Only monitor systems you are authorized to access.
- Follow the principle of least privilege.
- Keep the dashboard bound to 127.0.0.1.
- Do not expose the dashboard directly to the internet.
- Protect stored authentication events and security logs.
- Do not disable Windows security protections.
- Review detected threats before drawing conclusions.

AllamSec is a defensive monitoring and investigation
application. It does not replace professional endpoint
protection or enterprise security monitoring.

## Support

Report bugs and installation problems at:

https://github.com/KareemAllam123/AllamSec/issues

Include the application version, Windows version,
installation method, and relevant error information.

Do not publicly share passwords, credentials, private
security logs, or other sensitive information.