# AllamSec

### Windows Security Monitoring & Threat Detection Platform

**Version 1.3.0**

[![AllamSec Tests](https://github.com/KareemAllam123/AllamSec/actions/workflows/tests.yml/badge.svg)](https://github.com/KareemAllam123/AllamSec/actions/workflows/tests.yml)
[![Latest Release](https://img.shields.io/github/v/release/KareemAllam123/AllamSec)](https://github.com/KareemAllam123/AllamSec/releases)
![Platform](https://img.shields.io/badge/Platform-Windows-blue)
![License](https://img.shields.io/badge/License-MIT-green)
![Tests](https://img.shields.io/badge/Tests-2063%20Passed-brightgreen)

[![Microsoft Store](https://img.shields.io/badge/Microsoft%20Store-Download-0078D4)](https://apps.microsoft.com/detail/9N3CGK033SNT)

AllamSec is an open-source cybersecurity monitoring and threat
detection application designed to help users monitor Windows
authentication activity, identify suspicious behavior, investigate
security alerts, and understand the security activity occurring
on their systems.

Developed as an independent cybersecurity project, AllamSec
implements practical Security Operations Center (SOC) concepts,
including log collection, event correlation, threat detection,
risk scoring, alert management, and security visualization.

![AllamSec Security Dashboard](screenshots/dashboard-overview.png)

## Application Screenshots

### Monitoring Health

![Monitoring Health](screenshots/monitoring-health.png)

### Windows Security Events

![Windows Security Events](screenshots/windows-events.png)

### Threat Analytics

![Threat Analytics](screenshots/threat-analytics.png)

### Security Alert Management

![Security Alerts](screenshots/alert-management.png)

## Download

### Microsoft Store (Recommended)

AllamSec is available through the Microsoft Store.

[Download AllamSec](https://apps.microsoft.com/detail/9N3CGK033SNT)

The Microsoft Store provides a convenient installation and
update experience through its application distribution system.

Version availability may vary while updates undergo certification.

### GitHub Releases

Source code and available Windows distribution packages can
be found on the GitHub Releases page.

[View Releases](https://github.com/KareemAllam123/AllamSec/releases)

Standalone Windows installers may be unsigned and blocked by
Windows application-control policies.

Do not disable Windows security protections to install or
run AllamSec.

## What's New in Version 1.3.0

- Continuous TCP and UDP connection monitoring.
- Network connection lifecycle tracking.
- Network process identification and application statistics.
- Persistent network monitoring health information.
- Automatic network data retention and cleanup.
- Monitoring failure recovery and crash resilience.
- Improved background process management.
- Graceful shutdown and restart recovery.
- Hardened Windows authentication event collection.
- Improved dashboard request security.
- Locally bundled Chart.js visualizations.
- Offline dashboard analytics.
- Improved analytics empty states and error handling.
- Expanded automated regression and integration testing.
- Improved Windows executable, installer, and MSIX verification.

## Key Features

### Windows Security Event Monitoring

- Collects Windows Security authentication events.
- Supports successful authentication events (Event ID 4624).
- Supports failed authentication events (Event ID 4625).
- Provides continuous event collection.
- Supports configurable collection intervals.
- Uses checkpoints to track collection progress.
- Processes events in configurable batches.
- Stores collected events in a local SQLite database.
- Identifies relevant authentication and logon information.

### Threat Detection

- Detects repeated failed authentication attempts.
- Identifies potentially suspicious successful logins following
  repeated authentication failures.
- Supports configurable detection thresholds and time windows.
- Correlates relevant security events to generate alerts.
- Includes network event parsing and port-scan detection modules.

Network detection modules operate on supported network event
data supplied to the detection engine.

### Live Network Monitoring

- Collects local TCP and UDP connection metadata.
- Identifies associated processes when information is available.
- Tracks newly observed and closed connections.
- Maintains persistent connection lifecycle records.
- Stores network observations and collection snapshots locally.
- Supports configurable collection intervals.
- Provides automatic retention and cleanup controls.
- Reports collection health, failures, and recovery.
- Supports restart recovery and exclusive collector locking.

Network monitoring observes connection metadata rather than
capturing packet payloads. Live connection observations are
not automatically equivalent to confirmed security threats.

### Risk Scoring and Alert Management

- Assigns risk scores and severity classifications.
- Stores security alerts for investigation.
- Supports alert status updates.
- Supports investigation notes.
- Provides historical security alert information.

Detected threats are indicators requiring investigation,
not independent confirmation of a security compromise.

### Desktop Security Dashboard

AllamSec provides a dedicated desktop application interface
powered by PyWebView and Microsoft Edge WebView2.

The dashboard includes:

- Security overview.
- Authentication event statistics.
- Windows Security event viewer.
- Security alert management.
- Threat analytics and visualizations.
- Notification Center.
- Live authentication and network monitoring health information.
- Offline threat analytics.
- Improved analytics empty states and error handling.

The application uses a local Flask and Waitress backend.
The dashboard is bound to the local loopback address.

### Monitoring Health

The monitoring health dashboard displays:

- Dashboard availability.
- Windows Security log access.
- Collector status.
- Monitoring interval.
- Completed collection cycles.
- Collection errors.
- Recently collected events.
- Recently generated alerts.
- Last successful collection time.

Monitoring health information refreshes automatically.

### Notifications

- Generates notification previews for detected threats.
- Supports configurable notification severity thresholds.
- Supports optional SMTP email notifications.
- Keeps email delivery disabled by default.

### Application Lifecycle

- Automatically starts the local dashboard.
- Checks Windows Security log access.
- Starts monitoring when the required permissions are available.
- Opens the dedicated AllamSec desktop window.
- Automatically starts network monitoring when enabled.
- Coordinates graceful shutdown of managed components.
- Preserves monitoring checkpoints and database history.
- Supports recovery after application restart.

## Windows Monitoring Permissions

AllamSec does not require the entire application to run as
administrator when the current Windows account already has
the required Security Event Log access.

If access is unavailable, the dashboard remains functional,
but live Windows Security monitoring is inactive.

### Configure Monitoring

On a computer you own or are authorized to administer,
you can delegate event-log reading permissions to your
Windows account.

First, open regular PowerShell and identify your account:

```powershell
whoami
```

Then open PowerShell as Administrator and run:

```powershell
Add-LocalGroupMember -SID "S-1-5-32-573" -Member "COMPUTER\Username"
```

Replace `COMPUTER\Username` with the account returned by
the `whoami` command.

Sign out of Windows and sign back in before launching
AllamSec normally.

The application also provides permission setup instructions
when Security Event Log access is unavailable.

### Important Permission Information

Membership in the Windows Event Log Readers group grants
account-level access to permitted Windows event logs.
This permission is not exclusive to AllamSec.

On managed computers, contact your system administrator
before changing account permissions.

To remove the delegated membership, run the following
in Administrator PowerShell:

```powershell
Remove-LocalGroupMember -SID "S-1-5-32-573" -Member "COMPUTER\Username"
```

Sign out and sign back in afterward.

Only remove membership that was specifically added for
this purpose. Existing organizational permissions should
not be modified without authorization.

## Technologies

| Category | Technologies |
|---|---|
| Programming | Python |
| Desktop Interface | PyWebView, Microsoft Edge WebView2 |
| Backend | Flask, Waitress |
| Database | SQLite |
| Frontend | HTML, CSS, JavaScript |
| Security | Windows Security Event Logs |
| Testing | pytest, unittest |
| Continuous Integration | GitHub Actions |
| Application Packaging | PyInstaller, Inno Setup, MSIX |
| Version Control | Git, GitHub |

## Installation from Source

### Requirements

- Windows 10 or Windows 11.
- Python 3.13 recommended.
- Microsoft Edge WebView2 Runtime.
- Internet connection for dependency installation.
- Appropriate Windows permissions for live event collection.

### Clone the Repository

Open regular PowerShell:

```powershell
git clone https://github.com/KareemAllam123/AllamSec.git
cd AllamSec
```

### Install Dependencies

```powershell
py -3.13 -m venv .venv

.\.venv\Scripts\python.exe -m pip install -r requirements.txt

.\.venv\Scripts\python.exe -c "from database.db_manager import initialize_database; initialize_database()"
```

For additional installation information, see
[INSTALL.md](INSTALL.md).

## Running AllamSec

### Desktop Application

From the project directory, run:

```powershell
.\.venv\Scripts\python.exe start_allamsec.py
```

The launcher checks Windows Security log access, starts
the required components, and opens the AllamSec desktop
application.

Close the application window to stop the components
managed by the launcher.

### Starting Components Individually

Start the local dashboard:

```powershell
.\.venv\Scripts\python.exe -m dashboard.server
```

Start Windows monitoring:

```powershell
.\.venv\Scripts\python.exe -m app.monitor_launcher
```

The monitoring component requires appropriate Windows
Security Event Log access.

Press `Ctrl+C` to stop manually launched components.

### Local Dashboard Address

```text
http://127.0.0.1:5000
```

The desktop application uses this local backend by default.

Do not expose the dashboard directly to the internet.

## Configuration

AllamSec uses `config.json` to configure monitoring
and detection behavior.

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

### Application Data

For packaged installations, writable application data
is stored under:

```text
%LOCALAPPDATA%\AllamSec
```

Application data may include:

- Security event database.
- Monitoring checkpoints.
- Application configuration.
- Runtime logs.
- Monitoring health information.
- Network observations and connection lifecycle records.
- Network collection snapshots and retention status.

Writable data is separated from the application
installation directory.

## Detection Examples

### Possible Brute-Force Attack

Five failed authentication attempts within the configured
60-second window can trigger a HIGH-severity alert when
the detection rule's correlation conditions are satisfied.

### Possible Account Compromise

A successful authentication following repeated failed
attempts can trigger a CRITICAL-severity alert when
the relevant detection criteria are satisfied.

These alerts require investigation and do not independently
establish that an account has been compromised.

## Automated Testing

AllamSec includes automated tests covering:

- Security event parsing.
- Windows authentication event collection.
- Restricted event query validation.
- Brute-force detection.
- Port-scan detection.
- Event correlation.
- Database operations.
- Configuration validation.
- Monitoring behavior.
- Runtime logging.
- Network connection collection and lifecycle tracking.
- Network database retention and recovery.
- Dashboard request security.
- XML parsing security.
- Windows system executable validation.
- Desktop process lifecycle management.
- Graceful shutdown and restart behavior.
- Offline analytics and interface behavior.
- Other application components.

### Run Tests

```powershell
.\.venv\Scripts\python.exe -m pip install pytest

.\.venv\Scripts\python.exe -m pytest -q
```

Latest verified local result:

```text
Standard regression: 2,060 passed, 3 live tests skipped
Additional live authentication tests: 3 passed
Total: 2,063 primary tests and 2 subtests passed
```

## Continuous Integration

AllamSec uses GitHub Actions for automated testing
and Windows application packaging.

| Workflow | Purpose |
|---|---|
| tests.yml | Automated application tests |
| build-windows.yml | Windows installer build and verification |
| build-msix.yml | Microsoft Store package build and verification |
| test-frozen.yml | Frozen executable integration verification |

Packaged application verification workflows are designed
to check:

- Required application file validation.
- Application installation.
- Local dashboard availability.
- Application identity and version verification.
- Monitoring health API verification.
- Native desktop window detection.
- Successful monitoring collection when access is available.
- Graceful application shutdown.
- Background process cleanup.
- Local dashboard port release.
- Application uninstallation.

These checks help identify regressions but do not
guarantee compatibility with every Windows configuration.

[View GitHub Actions](https://github.com/KareemAllam123/AllamSec/actions)

## Project Structure

```text
AllamSec/
|-- .github/
|   |-- workflows/
|-- app/
|-- dashboard/
|   |-- templates/
|   |-- static/
|-- database/
|-- detection/
|-- packaging/
|   |-- licenses/
|   |-- msix/
|   |-- windows/
|-- screenshots/
|-- tests/
|-- tools/
|-- AllamSec.spec
|-- AllamSec-Setup.iss
|-- config.json
|-- config.example.json
|-- INSTALL.md
|-- LICENSE
|-- PRIVACY.md
|-- README.md
|-- requirements.txt
|-- setup.bat
|-- start_allamsec.py
|-- start_allamsec.bat
|-- start_monitor.bat
```

## Privacy

AllamSec processes security information locally by default.

Collected security information may include authentication
events, usernames, IP addresses, computer names, security
alert details, network endpoints, connection states,
process identifiers, and application information.

Network connection monitoring does not capture packet
payloads. Network data is stored locally and is subject
to configurable retention controls.

Dashboard analytics use locally bundled JavaScript and
do not require an external charting CDN.

Optional SMTP notifications may transmit security alert
information to a user-configured email provider.

Email delivery is disabled by default.

For additional information, see the
[Privacy Policy](PRIVACY.md).

## Security Considerations

- Only monitor systems you are authorized to access.
- Keep the dashboard bound to the local loopback address.
- Do not expose the dashboard directly to the internet.
- Do not disable Windows security protections.
- Follow the principle of least privilege.
- Protect locally stored security information.
- Review alerts before drawing conclusions.
- Follow applicable organizational security policies.

AllamSec is a defensive monitoring and investigation
application. It does not currently provide automatic
threat blocking, malware removal, or endpoint isolation.

It is not a replacement for enterprise SIEM platforms,
endpoint detection solutions, antivirus software,
or professional incident response services.

## Development Roadmap

### Version 1.3.0 - Network Intelligence and Reliability

Implemented:

- Live TCP and UDP connection monitoring.
- Persistent network connection lifecycle tracking.
- Network monitoring health and retention.
- Improved application lifecycle management.
- Dashboard and event collection security hardening.
- Offline analytics and expanded testing.

### Planned - Expanded Network Intelligence

- Dedicated network investigation visualizations.
- Expanded network threat correlation.
- Additional network detection capabilities.

### Planned - Endpoint Monitoring

- Process activity monitoring.
- File integrity monitoring.
- Additional Windows security telemetry.
- Expanded endpoint security analytics.

### Planned - Security Response

- Enhanced alert investigation.
- Additional notification integrations.
- Security reporting and data export.
- Controlled security response capabilities.

### Long-Term Goals

- Expanded operating system support.
- Improved security event correlation.
- Additional detection capabilities.
- Broader security monitoring integrations.

Planned features are subject to change and are not
included unless explicitly identified as implemented.

## Release History

### v1.3.0 - Network Intelligence and Reliability

- Introduced continuous TCP and UDP connection monitoring.
- Added persistent connection lifecycle tracking.
- Added network monitoring health and retention controls.
- Improved process shutdown and restart recovery.
- Hardened Windows authentication event collection.
- Added dashboard security protections.
- Introduced offline analytics and improved interface states.
- Expanded automated testing and package verification.

### v1.2.0 — Desktop Application and Monitoring Improvements

- Introduced a dedicated desktop interface.
- Added delegated monitoring permission support.
- Added integrated permission setup instructions.
- Introduced live monitoring health information.
- Implemented restricted authentication event collection.
- Improved application startup and shutdown.
- Expanded automated testing and package verification.
- Improved third-party license documentation.

### v1.1.0 — Windows Packaging Support

- Added Windows executable and installer configurations.
- Introduced Microsoft Store MSIX distribution.
- Updated the launcher for packaged execution.
- Added centralized filesystem path management.
- Added persistent application data storage.
- Introduced automated Windows build workflows.

### v1.0.1 — Installation and Startup Improvements

- Improved installation documentation.
- Introduced a combined dashboard and monitoring launcher.
- Updated application version information.

### v1.0.0 — Initial Release

- Established the initial AllamSec release.

## Code Signing and Distribution

AllamSec is maintained by
[KareemAllam123](https://github.com/KareemAllam123).

Microsoft Store distribution uses Microsoft's application
distribution and signing process.

Standalone GitHub Windows binaries are not currently
signed through SignPath Foundation.

Unsigned standalone binaries may be blocked by Windows
application-control policies.

### Release Responsibilities

- Author and committer: KareemAllam123.
- Reviewer: KareemAllam123.
- Release approver: KareemAllam123.

External contributions are subject to maintainer review.

## License

AllamSec's original source code is released under the
[MIT License](LICENSE).

Third-party dependencies remain subject to their
respective licenses and copyright notices.

Supplementary third-party license files are maintained
in the `packaging/licenses/` directory.

Packaged distributions include generated third-party
license documentation.

The proxy_tools dependency reports MIT licensing in its
package metadata, while its upstream repository provides
a BSD-style license file. The upstream license text is
preserved in the supplementary license directory and
included in generated third-party notices.

Windows installer packaging uses Inno Setup by Jordan
Russell and Martijn Laan.

## Contributing

Contributions, bug reports, and feature suggestions
are welcome.

[Open an Issue](https://github.com/KareemAllam123/AllamSec/issues)

## Disclaimer

AllamSec is intended for educational use, cybersecurity
research, and authorized defensive security monitoring.

Users are responsible for complying with applicable laws,
organizational policies, and system access requirements.

---

Developed and maintained by Kareem Allam.