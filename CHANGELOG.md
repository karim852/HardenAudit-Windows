# Changelog

## 1.1.2

Fixed
- End-of-life dates checked one by one: Windows 10 and 11 21H2 by edition, Pro Education, Enterprise multi-session, Python 3.5 and 3.10, PHP 5, PostgreSQL 9, MySQL 5.6.
- Office 2021 and LTSC 2021 are reported as end of support (13 October 2026).
- An Extended Security Updates licence no longer counts once the program itself has ended (Server 2012 and 2012 R2).
- Same results with every regional setting (Turkish and Thai gave differences).
- One very long version number stopped the "Installed software" checks.
- CIS view: the catalogue was not loaded when only one list matches the host.
- `Run-HardenAudit.cmd -NtfsPaths D:\A,D:\B` now reads both folders.
- `-Pseudonymize`: Active Directory site, serial number and asset tag are replaced too.
- Full disk or bad output folder: clear error instead of a broken report.
- Report: readable severity badges in the light theme, no spreadsheet formula in the CSV files.

Added
- End-of-life dates: Windows Server Semi-Annual Channel, .NET Framework 4.6.2, .NET Core 1 and 2.0, older PHP, Python, Node.js, PostgreSQL and MariaDB, MariaDB 13, MySQL 26.
- Test scenario S15: odd data and five regional settings.

## 1.1.1

Wrong results fixed:

- HA-6001: Store apps, vendor drivers and applications (Office, SQL Server, .NET) in the update
  history counted as an OS update, so a host without Windows patches for months could be "Passed".
- HA-1105: Windows LAPS set through Intune or the local configuration was not detected. The policy
  keys are now read in Microsoft's order; the first one with a setting wins.
- Firewall: a block rule limited to some remote addresses marked the port as blocked for everyone.
- HA-1008: when the Administrators group holds an orphaned SID (ADSI fallback), domain and Entra ID
  administrators were not listed.
- Dates were wrong with some regional settings (Saudi Arabia, Iran, Thailand; Denmark and Finland
  for the time), in the report, in the file names and in every age computed from them.

Robustness and confidentiality:

- One check that fails no longer stops the run without a report: it is listed in the collection
  errors and the other categories are assessed.
- With `-Pseudonymize`, HardeningKitty's own report and log (real names) are moved to
  `_mapping_KEEP_ON_SITE`. With 1.1.0 they stayed next to the report: remove them before sharing.
- `Run-HardenAudit.cmd`: options and folders with spaces work after the elevation prompt.

Tables (December 2026):

- 7-Zip older than 25.00 (CVE-2025-11001, CVE-2025-11002).
- Windows 11 26H1 and 26H2, 25H2 Enterprise date, IoT Enterprise LTSC 2024, Windows Server 2025
  (14 November 2034) and Windows Server 23H2.
- New branches for PHP, Python, Node.js, PostgreSQL, MySQL, MariaDB, Tomcat 9, SQL Server 2025, .NET 11.

Tests: 1.1.0 fails more than 50 of the new assertions. The integration test on real Windows also runs
HardeningKitty in pseudonymized mode, and the launcher is tested with spaces and `&`.

## 1.1.0

- Animated console: banner, scanning beam with elapsed time on the step in progress
  (live HardeningKitty check count), one line per collector, counts per category with the High /
  Critical findings listed under it, score gauge and severity strip at the end. Plain lines as
  before when the output is redirected, in CI, outside a real console, with `NO_COLOR`,
  `HA_PLAIN=1` or `-Plain`. 24-bit colours on Windows 10 1703+ / Windows Terminal, console colours
  before, ASCII glyphs before Windows 10 / Server 2016.
- The report opens in the default browser at the end (`-NoOpen` to skip; never in CI or with
  redirected output; Server Core prints the path instead). The launcher no longer opens an older
  report when a run produced none, and no longer fails on Server Core (no `explorer.exe`).
- Report: ice-blue accent instead of lime (sidebar, logo, buttons, host card).
- Report: the detail window was pushed half off screen on phones and narrow windows.
- Report: results with "; " inside parentheses are no longer cut into several rows; evidence
  items start with a capital.
- French Windows: the script is saved as UTF-8 with BOM so Windows PowerShell 5.1 reads the
  non-ASCII names correctly (e.g. the French `Invité` Guest account was never matched).
- Launcher: clear message when the `-NmapXml` file does not exist.

## 1.0.0

First public release of HardenAudit for Windows.

- HardeningKitty 0.9.4 baseline (scip AG, bundled unmodified) and 118 extended read-only checks
  (`HA-xxxx`) in audit format: result, expected, risk, recommendation, ISO 27002:2022 and CIS
  Controls v8 reference, expected evidence.
- Accounts, password and lockout policy against CIS Level 1 (local, LSA, Default Domain Policy
  over LDAP, LAPS, state of every local account), network listeners and firewall reachability,
  installed software, shares and NTFS rights, system, time, updates, firewall, services and
  policy registry.
- Logging & detection: audit subcategories by GUID, event coverage of 39 key events (can it be
  generated, was it seen, is it forwarded), SIEM forwarder configurations, optional canary event.
- Applications & containers: Docker, WSL, Windows containers, Hyper-V, kubelet, IIS, Apache,
  nginx, Tomcat, SCHANNEL, SQL Server, MySQL / MariaDB, PostgreSQL, Redis / Memurai, MongoDB,
  Elasticsearch, memcached, PHP and machine certificates. Secrets are never copied.
- End of life: OS banner (ESU licences detected) and table for .NET, SQL Server, PHP, Python,
  Node.js, PostgreSQL, MySQL, MariaDB, Tomcat and Apache httpd (tables dated December 2026).
- CIS Benchmark view with the HardeningKitty CIS list matching the OS.
- Self-contained HTML report (DM Sans embedded, no external call, light / dark theme, print,
  CSV exports, global search, phone layout), findings CSV and full JSON.
- Subtle report motion (count-up, sliding highlight, spring detail window, decoded IDs), off
  with the reader's reduce-motion setting, in print, or with `<html data-motion="off">`.
- Optional pseudonymization with a re-identification table kept on site.
- Demo mode with fictional data; mocked test suite for Windows PowerShell 5.1 and PowerShell 7;
  integration test for disposable machines; GitHub Actions CI on Windows Server 2022 / 2025 and
  release workflow.
