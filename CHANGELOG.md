# Changelog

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
