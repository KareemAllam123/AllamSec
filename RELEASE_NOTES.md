# AllamSec v1.3.0

## Network Intelligence, Security, and Reliability

AllamSec v1.3.0 expands the desktop security monitoring
platform with continuous network connection monitoring,
persistent network history, improved application lifecycle
management, and additional security protections.

## Live Network Monitoring

- Continuous TCP and UDP connection metadata collection.
- Network process identification and application statistics.
- Persistent connection lifecycle tracking.
- Detection of newly observed and closed connections.
- Network observation and snapshot storage.
- Configurable monitoring intervals.
- Automatic retention and cleanup controls.
- Persistent monitoring health and failure recovery.
- Exclusive collector locking and restart recovery.

## Application Reliability

- Improved desktop background process coordination.
- Graceful authentication and network collector shutdown.
- Improved dashboard server shutdown.
- Process tree tracking and cleanup.
- Checkpoint preservation.
- Database history preservation across restarts.
- Improved recovery from unexpected process termination.

## Security Improvements

- Restricted Windows authentication event queries.
- Validated event record identifiers and collection limits.
- Trusted Windows system executable resolution.
- Hardened XML parsing with defusedxml.
- Dashboard trusted-host validation.
- Cross-site request forgery protection.
- Content Security Policy and additional security headers.
- Local-only dashboard configuration.
- Improved third-party license documentation.

## Dashboard Improvements

- Locally bundled Chart.js visualizations.
- Offline analytics support.
- Improved analytics empty states.
- Scalable vector interface icons.
- Improved error and timeout handling.
- Refresh request coordination.
- Local application favicon.
- Removal of external charting CDN dependencies.

## Testing and Verification

Verified local release candidate results:

- 2,060 standard automated tests passed.
- 3 additional live Windows authentication tests passed.
- 2 additional subtests passed.
- 11 manual browser analytics checks passed.
- 13 manual packaged desktop checks passed.
- Frozen network monitoring integration tests passed.
- Frozen dashboard integration tests passed.
- Native desktop startup and shutdown tests passed.
- Monitoring restart and persistence tests passed.
- Database integrity and duplicate prevention checks passed.
- Windows installer and MSIX compilation succeeded.
- Package integrity checks passed.
- Four GitHub workflows passed local syntax validation.

Installation and uninstallation verification of the final
distribution packages remains a release requirement.

## Configuration

Network monitoring is enabled by default.

Default network settings include a 10-second collection
interval and 30-day retention period, with configurable
record limits and automatic cleanup.

Older configurations without a network monitoring section
are normalized using the default network settings.

## Installation

Microsoft Store:

https://apps.microsoft.com/detail/9N3CGK033SNT

GitHub Releases:

https://github.com/KareemAllam123/AllamSec/releases

Version availability depends on release publication and
Microsoft Store certification.

## Privacy

Authentication and network monitoring information is
processed locally by default.

Network monitoring collects connection metadata rather
than packet payloads.

Optional SMTP notifications remain disabled by default.

Protect local databases, monitoring checkpoints, runtime
logs, and other collected security information.

## Known Limitations

- Live Windows authentication monitoring focuses on
  Security Event IDs 4624 and 4625.
- Network monitoring does not capture packet payloads.
- Network connection observations do not independently
  establish malicious activity.
- Some process information may be unavailable because
  of Windows access restrictions.
- Automatic threat blocking and malware removal are
  not supported.
- Unsigned standalone binaries may be blocked by
  Windows application-control policies.
- Do not disable Windows security protections to
  install or run AllamSec.

AllamSec is not a replacement for enterprise SIEM,
endpoint detection, antivirus, or incident response
solutions.

## License

AllamSec's original source code is released under the
MIT License. Third-party dependencies retain their
respective licenses and copyright notices.

Developed and maintained by Kareem Allam.
