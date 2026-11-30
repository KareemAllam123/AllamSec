# AllamSec v1.2.0

## Desktop Application and Monitoring Improvements

AllamSec v1.2.0 introduces a dedicated Windows desktop application,
improved monitoring permissions, live monitoring health information,
and a more reliable application startup and shutdown experience.

## Highlights

- Dedicated desktop application powered by PyWebView.
- Integrated Microsoft Edge WebView2 interface.
- Console-free packaged application startup.
- Non-administrator monitoring with delegated permissions.
- Integrated monitoring permission setup instructions.
- Live monitoring health dashboard.

## Security and Monitoring

- Restricted Windows authentication event collection.
- Continuous collection of supported Security events.
- Improved monitoring permission checks.
- Collection cycle and error reporting.
- Last successful collection tracking.
- Monitoring session status management.

## Application Improvements

- Dedicated AllamSec application icon.
- Automatic management of background components.
- Graceful desktop application shutdown.
- Improved runtime logging.
- Improved Windows application packaging.
- Expanded third-party license documentation.

## Testing and Reliability

- 284 automated tests passed.
- 2 additional subtests passed.
- Windows installer installation verification.
- Microsoft Store MSIX installation verification.
- Native desktop window verification.
- Monitoring collection verification.
- Graceful shutdown and process cleanup verification.
- Dashboard port release verification.

## Installation

Microsoft Store:

https://apps.microsoft.com/detail/9N3CGK033SNT

GitHub Releases:

https://github.com/KareemAllam123/AllamSec/releases

## Monitoring Permissions

AllamSec can run without administrator privileges when
the current Windows account has the required Security
Event Log access.

If access is unavailable, the dashboard provides
instructions for configuring delegated permissions.

Event Log Readers membership grants account-level access
to permitted Windows event logs, not exclusively to AllamSec.

## Known Limitations

- Live monitoring currently focuses on Windows
  authentication events 4624 and 4625.
- Live network traffic collection is not yet implemented.
- Automatic threat blocking is not currently supported.
- Standalone unsigned Windows binaries may be blocked
  by Windows application-control policies.
- Monitoring requires appropriate Windows permissions.
- Microsoft Store update availability depends on
  certification and publication.

## What's Next

Future development will focus on expanding network
visibility, endpoint monitoring, threat detection,
and security investigation capabilities.

## License

AllamSec's original source code is released under the
MIT License. Third-party dependencies retain their
respective licenses.

Developed and maintained by Kareem Allam.
