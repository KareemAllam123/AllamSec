# AllamSec Privacy Policy

**Last updated: December 6, 2026**

## 1. Overview

AllamSec is an open-source cybersecurity monitoring and threat detection application designed to help users analyze security events, identify suspicious activity, and review security alerts.

This policy describes the application's known data-handling behavior.

## 2. Information Processed

Depending on the enabled features and available data sources, AllamSec may process:

- System and Windows event logs
- Authentication and security events
- IP addresses and usernames
- Security alerts, detection results, and risk scores
- Notification delivery records and error information
- Local and remote network IP addresses and port numbers
- TCP and UDP connection metadata
- Connection states and observation timestamps
- Process identifiers and application information, when available
- Network connection lifecycle records
- Monitoring health, collection statistics, and retention information

Network monitoring is enabled by default and can be disabled
through the application configuration.

Network monitoring collects connection metadata rather than
packet payloads.

Security logs may contain sensitive information. Users should ensure they have authorization to monitor the systems and data they analyze.

## 3. Local Data Storage

AllamSec uses a local database to store security information,
including authentication events, alerts, notification history,
network observations, connection lifecycle records, and
collection snapshots.

Packaged installations use a writable application data
directory under %LOCALAPPDATA%\AllamSec. Windows package
isolation may affect the physical storage location.

Source installations store runtime data within the project
directory.

Monitoring checkpoints, configuration files, operational logs,
and monitoring status information may also be stored locally.

Local storage should not be assumed to provide application-level
encryption.

Users are responsible for securing their computer and protecting access to stored security information.

## 4. Dashboard Access

The AllamSec dashboard is restricted to the IPv4 loopback
address `127.0.0.1`. Non-loopback dashboard host configurations
are not supported.

The dashboard includes trusted-host validation, cross-site
request forgery protection, Content Security Policy, and
additional browser security headers.

Loopback access does not provide complete isolation from
other applications running on the same computer.

Users should restrict unauthorized access to their computer
and must not expose the dashboard directly to the internet.

## 5. Optional Email Notifications

AllamSec supports optional email notifications through a
user-configured SMTP server.

Email notifications are disabled by default.

When email notifications are enabled, alert messages may include:

- Alert type
- Severity
- Source IP address
- Username
- Risk score

These details are transmitted to the configured SMTP server and delivered to the designated recipient.

Email service providers may process or retain transmitted messages according to their own policies.

SMTP credentials are read from environment variables.

## 6. Application Logs

AllamSec may record operational messages, notification previews, and errors in application logs.

Notification previews may include security alert information such as usernames and IP addresses.

Users should protect application logs from unauthorized access.

## 7. Data Retention and Deletion

Network monitoring includes configurable automatic retention
and cleanup controls.

Default network retention settings include:

- Retention period: 30 days.
- Maximum network observations: 500,000.
- Maximum network snapshots: 200,000.
- Maximum closed connection lifecycles: 100,000.
- Cleanup interval: 3,600 seconds.

These controls apply to supported network monitoring records.
They do not guarantee deletion of every record after 30 days.
Active connection records and other operational information
may follow different retention rules.

Authentication events, security alerts, notification records,
checkpoints, and application logs may remain until removed
through supported application functions or by the user.

Uninstalling the application should not be assumed to remove
all previously stored security information.

Users should review and back up their data before deleting application files.

## 8. Third-Party Services

AllamSec supports integration with user-configured SMTP email services.

Use of an external email provider is subject to that
provider's applicable privacy and data-handling policies.

Dashboard analytics use locally bundled Chart.js resources
and do not require an external charting CDN.

Microsoft Store distribution, Windows, and the Microsoft
Edge WebView2 Runtime may have independent data-handling
practices governed by their respective privacy policies.

## 9. Security

AllamSec uses TLS for its configured SMTP email connection
and restricts its dashboard to local loopback access.

The application includes hardened Windows authentication
event collection, XML parsing protections, dashboard request
validation, and local database integrity safeguards.

These protections do not eliminate all security risks.

No software can guarantee complete security. Users should maintain appropriate system protections and restrict access to sensitive security information.

## 10. Changes to This Policy

This policy may be updated as AllamSec develops or additional functionality is introduced.

Updates will be published in the project's GitHub repository.

## 11. Contact

For privacy-related questions, open an issue in the AllamSec GitHub repository:

https://github.com/KareemAllam123/AllamSec/issues

Do not include private security logs, authentication records,
network history, credentials, or other sensitive information
in public issue reports.