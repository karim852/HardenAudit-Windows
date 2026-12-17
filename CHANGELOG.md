# Changelog

## Unreleased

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
