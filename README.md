<p align="center">
  <img src="docs/banner.jpg" alt="HardenAudit: Windows security hardening and audit toolkit" width="100%">
</p>

<p align="center">
<img src="https://img.shields.io/badge/PowerShell-5.1_+_7-3b82f6?style=flat-square&logo=powershell&logoColor=white">
<img src="https://img.shields.io/badge/Platform-Windows-0ea5e9?style=flat-square&logo=windows&logoColor=white">
<img src="https://img.shields.io/badge/Findings-118-ef4444?style=flat-square">
<img src="https://img.shields.io/badge/Baseline-HardeningKitty_0.9.4-a855f7?style=flat-square">
<img src="https://img.shields.io/badge/Mode-Read--only-22c55e?style=flat-square">
<img src="https://img.shields.io/badge/Report-Offline_HTML-0ea5e9?style=flat-square">
<img src="https://img.shields.io/badge/Install-Nothing-22c55e?style=flat-square">
<a href="../../actions/workflows/ci.yml"><img src="../../actions/workflows/ci.yml/badge.svg"></a>
<a href="docs/demo"><img src="https://img.shields.io/badge/Demo-Report-6fb6ff?style=flat-square"></a>
<img src="https://img.shields.io/badge/License-MIT-6b7280?style=flat-square">
<a href="https://ko-fi.com/k0r1m"><img src="https://img.shields.io/badge/Ko--fi-Support-FF5E5B?style=flat-square&logo=kofi&logoColor=white"></a>
</p>

<p align="center">
  <img src="docs/hardenaudit-report.gif" alt="HardenAudit for Windows report" width="100%">
  <br><sub>The demo report (fictional data): numbers count up, the highlight slides between views,
  findings cascade in and the detail window springs open. Recorded by CI on every report change.</sub>
</p>

---

Point HardenAudit at a Windows workstation or server and it tells you how hard it really is:
the **HardeningKitty baseline** (unmodified), then **118 extended checks** that a baseline does
not cover: local admins and dormant accounts, **password and lockout policy** against CIS,
**LAPS**, listening ports and firewall reachability, shares and NTFS rights, unquoted service
paths, **event logging and SIEM forwarding**, update status, **end-of-life OS and runtimes**,
and the **applications on the box**: Docker, WSL, IIS, Apache, nginx, Tomcat, SQL Server,
PostgreSQL, Redis, MongoDB and machine certificates.

Everything lands in one self-contained HTML report, plus a CSV of findings in audit format
(result, expected, risk, recommendation, ISO 27002:2022 and CIS Controls v8 reference,
expected evidence) and a JSON of every collected value.

**Read-only.** No setting is changed, nothing is installed, no service is restarted.

```powershell
Run-HardenAudit.cmd                       # double-click, accept the admin prompt
Run-HardenAudit.cmd -Pseudonymize         # names replaced, mapping kept on site
.\Invoke-HardenAudit.ps1 -Demo -OutputPath .\demo   # fictional demo report
```

---

## 📑 Table of contents

- [Installation](#-installation)
- [Running your first audit](#-running-your-first-audit)
- [The console](#-the-console)
- [The report](#-the-report)
- [Demo report](#-demo-report)
- [What is checked](#-what-is-checked)
- [Event coverage](#-event-coverage)
- [CIS Benchmark view](#-cis-benchmark-view)
- [Scores](#-scores)
- [Outputs and pseudonymization](#-outputs-and-pseudonymization)
- [CLI reference](#-cli-reference)
- [Tests](#-tests)
- [Credits](#-credits)
- [Ecosystem](#-ecosystem)

---

## 📦 Installation

### Requirements

| | |
|---|---|
| OS | Tested on Windows 10, Windows 11, Windows Server 2016, 2022 and 2025 (CI runs on Server 2022 and 2025) |
| PowerShell | Windows PowerShell 5.1 or PowerShell 7 |
| Rights | local administrator (works without, with reduced checks) |
| Install | none: HardeningKitty 0.9.4 is bundled, unmodified |
| Network | none: the report embeds its font and makes no external call |

### Get it

Download **`HardenAudit-Windows-<version>.zip`** from the [Releases](../../releases) page
and check it against `SHA256SUMS.txt`.

> Before extracting the zip: right-click it › **Properties** › tick **Unblock** › OK.
> This avoids the Windows "downloaded from the internet" warnings.

Or from source:

```powershell
git clone https://github.com/karim852/HardenAudit-Windows
cd HardenAudit-Windows
```

```
HardenAudit-Windows\
├── Run-HardenAudit.cmd         ← double-click this
├── Start-HardenAudit.ps1       launcher (elevation, output folder, opens the report)
├── Invoke-HardenAudit.ps1      the audit itself
├── HardeningKitty\             scip AG, v0.9.4, unmodified and signed
└── assets\                     report template + DM Sans font
```

---

## 🚀 Running your first audit

1. Double-click **`Run-HardenAudit.cmd`** and accept the administrator prompt.
2. Wait a few minutes. The console shows each step as it runs, then a summary; the report
   opens in the browser and the results folder opens in Explorer.
3. Results go to `HardenAudit_results` next to the tool (or `Desktop\HardenAudit_results`
   if that folder is read-only).

> **Only run it on hosts inside your authorized scope.** The outputs describe security
> weaknesses of the host: handle them as confidential.

---

## ⌨️ The console

<p align="center">
  <img src="docs/cli.gif" alt="HardenAudit console" width="100%">
  <br><sub>Real output of <code>-Demo</code> (fictional host). On a real run the COLLECT part shows
  HardeningKitty and each collector, with live counts.</sub>
</p>

In an interactive console the run is animated: a scanning beam with the elapsed time on the step
in progress (HardeningKitty shows its live check count), one line per collector, then each
category with its counts and its High / Critical findings listed under it, and a score gauge
that fills up at the end. When it finishes, **the report opens in the default browser**.

- Works in Windows PowerShell 5.1 and PowerShell 7, in the classic console and in Windows
  Terminal, on Windows 10 / 11 and Windows Server 2016 to 2025. 24-bit colours where the console
  supports them (Windows 10 1703+, Windows Terminal), the 16 console colours on older ones, ASCII
  glyphs on consoles older than Windows 10 / Server 2016 (or with `HA_ASCII=1`).
- Plain lines, as before (one line per message and per finding), when the output is redirected
  or logged, in CI, outside a real console (ISE, VS Code), with `NO_COLOR`, `HA_PLAIN=1` or `-Plain`.
- The report is not opened with `-NoOpen`, in CI, when the output is redirected or with
  `HA_NO_OPEN=1`. On Server Core (no browser) the console prints the path to copy instead.

<p align="center">
  <img src="docs/cli.png" alt="End of a run" width="80%">
</p>

---

## 🖥️ The report

<p align="center">
  <img src="docs/summary.jpg" alt="Summary" width="100%">
  <br><sub>Summary: open findings, HardeningKitty baseline, CIS compliance, both scores, the context
  of the run and end-of-life banners.</sub>
</p>

<p align="center">
  <img src="docs/findings.jpg" alt="Findings" width="49%">
  <img src="docs/finding-detail.jpg" alt="Finding detail" width="49%">
  <br><sub>Findings in audit format, filterable by severity and category; each one opens a detail
  window with result, risk, recommendation, references and expected evidence.</sub>
</p>

<p align="center">
  <img src="docs/summary-dark.jpg" alt="Summary, dark theme" width="49%">
  <img src="docs/baseline.jpg" alt="HardeningKitty baseline" width="49%">
  <br><sub>Dark theme (follows the system, or chosen in the sidebar) and the HardeningKitty results.</sub>
</p>

<p align="center">
  <img src="docs/accounts.jpg" alt="Accounts" width="49%">
  <img src="docs/cis.jpg" alt="CIS Benchmark" width="49%">
  <br><sub>Accounts and password policy, and the CIS view with the configuration detected for each check.</sub>
</p>

<p align="center">
  <img src="docs/ports.jpg" alt="Open ports" width="49%">
  <img src="docs/shares.jpg" alt="Shares and NTFS" width="49%">
  <br><sub>Listening ports with process, service and firewall reachability; shares and NTFS rights.</sub>
</p>

<p align="center">
  <img src="docs/logging.jpg" alt="Logging and detection" width="49%">
  <img src="docs/software.jpg" alt="Software" width="49%">
  <br><sub>Logging and detection (audit policy, event coverage, SIEM forwarding); installed software
  and end of life.</sub>
</p>

<p align="center">
  <img src="docs/mobile.jpg" alt="Phone layout" width="80%">
  <br><sub>The same report on a phone.</sub>
</p>

---

## 🎬 Demo report

[`docs/demo/`](docs/demo) holds the report of a **fictional** workstation, `WKS-CLIENT-A-01` in the
`client-a.local` domain, with the weaknesses `-Demo` plants on purpose: dormant and over-privileged
accounts, weak password policy, AnyDesk listening from a Downloads folder, Python 2 and other end-of-life software,
IIS pools running as LocalSystem, SQL Server and Redis exposed, privileged Docker containers.

| File | Content |
|---|---|
| [`hardenaudit_WKS-CLIENT-A-01_demo.html`](docs/demo/hardenaudit_WKS-CLIENT-A-01_demo.html) | the report: download it and open it in a browser |
| [`…_demo_findings.csv`](docs/demo/hardenaudit_WKS-CLIENT-A-01_demo_findings.csv) | the findings in audit format |
| [`…_demo_data.json`](docs/demo/hardenaudit_WKS-CLIENT-A-01_demo_data.json) | the data behind it |

Every name and address is invented. The files are rebuilt by CI (`readme-gif.yml`) whenever the
report or the demo changes; locally: `.\Invoke-HardenAudit.ps1 -Demo -OutputPath .\demo`.

---

## 🔍 What is checked

| Area | Checks (IDs `HA-xxxx`) |
|---|---|
| 👤 **Accounts** | Administrators members (by SID, works on localized Windows), local admin accounts, dormant accounts (45 days by default, CIS v8 5.3), non-expiring and not-required passwords, old passwords, orphaned SIDs, domain groups with local admin rights; on domain members: profiles, logons from the Security log, cached logons, machine account password |
| 🔑 **Password policy** | Effective local policy (secedit) and LSA settings against CIS Level 1 (length, complexity, history, ages, lockout, reversible encryption, LM hash, blank passwords, LmCompatibilityLevel); Default Domain Policy over LDAP (read-only) and fine-grained policies when readable; Windows LAPS (Intune, Group Policy or local configuration) and legacy LAPS; password state of every local account (Windows equivalent of `chage -l`) · HA-1101 to HA-1107 |
| 🌐 **Network** | TCP / UDP listeners with process, path and service; risky services (FTP, Telnet, TFTP, VNC, SNMP, RDP, databases, remote tools, LLMNR, NetBIOS, WinRM HTTP); listeners running from user-writable folders; firewall reachability per port; optional nmap comparison |
| 📦 **Software** | Machine and user hives; vulnerable or end-of-life rules (Office ≤ 2019, SQL Server ≤ 2014, Python 2, WinRAR < 7.13, 7-Zip < 25.00, PuTTY < 0.81, RMM tools…) |
| ⏳ **End of life** | Red banner when the OS is out of support (ESU licences detected); support ending within 6 months; table for .NET / .NET Framework, SQL Server, PHP, Python, Node.js, PostgreSQL, MySQL, MariaDB, Tomcat, Apache httpd · HA-6006, HA-3201 |
| 🧱 **Applications & containers** | Docker (TCP API 2375/2376, docker-users, privileged containers, engine socket and host mounts), WSL, Windows containers, Hyper-V, kubelet; IIS (bindings, HTTPS, directory browsing, Basic auth, WebDAV, pool identities, version headers), Apache, nginx, Tomcat (clear-text tomcat-users.xml); SCHANNEL protocols; SQL Server, MySQL / MariaDB, PostgreSQL, Redis / Memurai, MongoDB, Elasticsearch, memcached; PHP; machine certificates · HA-8001 to HA-8040 |
| 📁 **Shares & NTFS** | Share and NTFS rights (broad write / read, anonymous, guest), writable service and PATH folders, Program Files and custom paths, unquoted service paths |
| 🖥️ **System** | OS and patch level, NTP / W32Time source, security features |
| 🔄 **Updates** | History and hotfixes, failed updates, pending reboot, WSUS / AU policy |
| 📜 **Logging & detection** | Log sizes, 12 audit subcategories (by GUID, language-independent), 4688 command line, Sysmon, WEF, SIEM forwarders, EDR / AV, Defender signatures, log clearing, event coverage (below) |

Secrets are **never copied**: only their presence is reported (forwarder keys, Redis
`requirepass`, Tomcat passwords). Rotate any secret the report points at.

---

## 📡 Event coverage

For 39 key detection events (4624, 4625, 4688, 4720, 4732, 4719, 7045, 4104, Sysmon 1 / 3 / 10
/ 22, Defender 1116 / 5001, RDP 1149, WMI 5861…; 4768 / 4769 on domain controllers) the
Logging & detection page answers three questions:

1. **Can the host generate it?** Checked against the audit policy, PowerShell logging,
   operational channels, Sysmon and Defender.
2. **Was it actually seen?** Every channel is read over `-EventWindowDays` (7 by default) and
   events are counted per ID, capped by `-EventSampleMax`.
3. **Is it forwarded?** Splunk UF, Winlogbeat, NXLog and Wazuh / OSSEC configurations are read
   locally. WEF and centrally managed agents are flagged "to confirm with the SOC".

`-EmitCanaryEvent` writes **one** Application event (ID 999) with a random token, so you can
search it in the SIEM and prove the collection end to end.

---

## 📋 CIS Benchmark view

```powershell
Run-HardenAudit.cmd -Cis
```

Runs HardeningKitty with the CIS list that matches the OS and fills the **CIS Benchmark**
page: per section, the checks (Passed / Failed / Not applicable for the host role), the
compliance rate and every detected value labelled with its CIS recommendation number.
Commercial use of CIS Benchmarks requires a CIS SecureSuite membership.

---

## 📊 Scores

Two scores, never mixed:

| Score | Source |
|---|---|
| Baseline | HardeningKitty's own score, taken as produced, unchanged method |
| Extended checks | `1 + 5 × points / (4 × rated checks)` with Passed 4, Low 2, Medium 1, High and Critical 0 |

---

## 📤 Outputs and pseudonymization

| File | Content |
|---|---|
| `*.html` | the report, self-contained, works offline |
| `*_findings.csv` | findings in audit format, UTF-8 with BOM (opens in Excel) |
| `*_data.json` | every collected value |

With `-Pseudonymize`, host, domain, user and group names (and names found in certificates,
IIS bindings, docker-users and WSL owners) are replaced in the outputs. The re-identification
table is written to `_mapping_KEEP_ON_SITE\`, together with HardeningKitty's own report and log, which
hold the real names: **this folder stays with the audited organisation**.

---

## ⌨️ CLI reference

```powershell
# Launcher (elevation + output folder + opens the report)
Run-HardenAudit.cmd [-Pseudonymize] [-Cis] [-OutputPath <dir>] [-NtfsPaths D:\Shares] [-EmitCanaryEvent] [-Plain] [-NoOpen]

# The audit itself, in an elevated PowerShell
.\Invoke-HardenAudit.ps1 -RunHardeningKitty -Pseudonymize
.\Invoke-HardenAudit.ps1 -RunHardeningKitty -HardeningKittyPath .\HardeningKitty\HardeningKitty.psm1 `
    -FileFindingList .\HardeningKitty\lists\finding_list_cis_microsoft_windows_11_enterprise_24h2_machine.csv
.\Invoke-HardenAudit.ps1 -HardeningKittyReport .\hardeningkitty_report.csv -NtfsPaths D:\Shares,D:\Apps
.\Invoke-HardenAudit.ps1 -EventWindowDays 30
.\Invoke-HardenAudit.ps1 -SkipEventSampling
.\Invoke-HardenAudit.ps1 -NmapXml .\scan.xml
.\Invoke-HardenAudit.ps1 -Demo -OutputPath .\demo
.\Invoke-HardenAudit.ps1 -RunHardeningKitty -Plain -NoOpen   # plain lines, report not opened
```

| Parameter | Effect |
|---|---|
| `-OutputPath` | results folder |
| `-RunHardeningKitty` / `-HardeningKittyPath` | run the bundled or another HardeningKitty |
| `-FileFindingList` / `-UseCisList` | finding list to use / the CIS list for this OS |
| `-HardeningKittyReport` | reuse an existing HardeningKitty CSV |
| `-StaleDays` · `-PasswordMaxAgeDays` · `-MaxAdminMembers` | thresholds (45 · 365 · 3) |
| `-NtfsPaths` | extra folders for the ACL review |
| `-Pseudonymize` | replace names, keep the mapping on site |
| `-EventWindowDays` · `-EventSampleMax` · `-SkipEventSampling` | event counting |
| `-EmitCanaryEvent` | write one SIEM test event |
| `-NmapXml` | compare with an nmap XML scan |
| `-Demo` | fictional demo report, any OS with pwsh |
| `-Plain` | plain console lines instead of the animated console |
| `-NoOpen` | do not open the report in the browser at the end |

If the execution policy blocks the script: `powershell -ExecutionPolicy Bypass -File .\Invoke-HardenAudit.ps1 …`
for this session only, or sign it with your code-signing certificate.

---

## 🧪 Tests

```powershell
.\tests\Invoke-HATests.ps1              # Windows PowerShell 5.1 or pwsh 7, any OS
.\tests\Invoke-HATests.ps1 -KeepOutput
```

The suite dot-sources the script, replaces every Windows cmdlet with a mock and audits fictional
hosts: weak workstation, hardened workstation, every collector failing, domain controller,
non-administrator, pseudonymization, workgroup, LAPS sources, a check that crashes, another
regional calendar and demo. It checks the severity of each
finding, that a failed collection gives "Info / not collected" and never a false "Passed",
that secrets and names never reach the outputs, that hostile strings cannot break the HTML,
the score formula and the output files. Exit code = number of failed assertions.

`tests\Invoke-HAIntegration.ps1` seeds real weaknesses on a **disposable** machine and checks
that each one is detected; `tests\Invoke-HAOnHyperV.ps1` and `tests\sandbox\` run it in a
Hyper-V checkpoint or Windows Sandbox. `tests\ui_audit.py` clicks through every view, tab,
sort, export, print, theme and search of a report in Chrome.

---

## 🙏 Credits

| | Project | Role |
|---|---|---|
| **HardeningKitty** | [scipag/HardeningKitty](https://github.com/scipag/HardeningKitty) | the baseline, bundled unmodified (MIT) |
| **CIS Benchmarks** | [cisecurity.org](https://www.cisecurity.org) | the recommendations behind the CIS view |
| **DM Sans** | [Google Fonts](https://fonts.google.com/specimen/DM+Sans) | report font (SIL OFL 1.1) |

---

## 🌐 Ecosystem

| | Tool | Domain |
|---|---|---|
| ☁️ | [**Kumo** 蜘蛛](https://github.com/karim852/KUMO-Domain-Recon-Tool) | domain OSINT & reconnaissance |
| 🕸 | [**Kumo Recon**](https://github.com/karim852/kumo-recon-browser-extension) | browser extension, recon on the site you are on |
| 🌑 | [**Kage** 影](https://github.com/karim852/Kage-DFIR-toolkit) | DFIR host triage |
| 🎯 | [**Kamstrike**](https://github.com/karim852/KAMSTRIKE) | camera, NVR and DVR exploitation |
| 🛡️ | **HardenAudit** 監査 · Windows | hardening audit, you are here |
| 🐧 | [**HardenAudit** 監査 · Linux](https://github.com/karim852/HardenAudit-Linux) | the same audit for Linux hosts |

---

> ⚠️ **For authorized security assessments only.**
> Only run HardenAudit on hosts you own or have explicit written permission to audit.
> The reports describe security weaknesses: handle them as confidential.

<p align="center"><sub>Built for those who check twice. 監査</sub></p>
