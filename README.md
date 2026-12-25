# Linux Privilege Escalation Audit Toolkit

A Python and Tkinter-based cybersecurity project with two complementary audit interfaces: a local Linux host audit and an Nmap-driven remote network-service assessment.

> **Research and lab-use notice:** This is an educational prototype. It reports security indicators and heuristic findings. It does not prove that a target is exploitable, and it is not a replacement for a validated vulnerability scanner, authenticated configuration audit, or manual security assessment.

## Project overview

The repository contains two separate desktop applications:

| Component | Purpose | Main technology |
|---|---|---|
| Local audit | Inspects selected filesystem, account, process, and system-version indicators on the machine running the application | Python, Tkinter, Linux utilities |
| Remote audit | Enumerates reachable TCP services and fingerprints selected service/OS details on an authorized target | Python, Tkinter, Nmap |

The remote component does not establish an SSH session or execute the local audit commands on the remote machine. It assesses network-visible services from the scanner host.

## Detection workflow

```mermaid
flowchart TD
    A["Launch toolkit"] --> B{"Choose audit interface"}
    B --> C["Local host audit"]
    B --> D["Remote network audit"]
    C --> C1["SUID and SGID path enumeration"]
    C --> C2["Current-user writable path search"]
    C --> C3["Cron directory presence and /etc/passwd write check"]
    C --> C4["Root processes, kernel, sudo version, user and UID"]
    C1 --> E["Categorized findings"]
    C2 --> E
    C3 --> E
    C4 --> E
    D --> D1["Nmap TCP port discovery"]
    D --> D2["Service-version detection"]
    D --> D3["OS fingerprinting"]
    D --> D4["Selected NSE script probes"]
    D1 --> F["Static rule matching"]
    D2 --> F
    D3 --> F
    D4 --> F
    F --> G["High, Medium and Informational findings"]
    E --> H["GUI summary and mitigation guidance"]
    G --> H
    H --> I["Export TXT or HTML report"]
```

## Local audit capabilities

The local Tkinter interface currently checks:

- **SUID and SGID paths:** enumerates filesystem paths carrying the respective permission bits and displays them in the high-risk tab.
- **Writable paths:** searches for paths writable by the account running the scanner, excluding `/proc`, `/sys`, and `/dev`. The current implementation labels the aggregate result as "world-writable", but the command used is `find -writable`, which does not specifically test the world-write permission bit.
- **Cron directories:** reports whether selected cron directories exist. It does not currently inspect cron files for unsafe ownership or write permissions.
- **Account-file check:** checks whether the current process can write to `/etc/passwd`.
- **System context:** displays root process names, kernel release, sudo version, current username, and UID.

The interface includes summary, mitigation, and classification dialogs, plus TXT and HTML report export.

**Interpretation note:** A SUID/SGID bit or a writable path is an audit lead, not automatic proof of a privilege-escalation vulnerability. The local summary counters represent triggered check categories, not a count of every path listed in the results.

## Remote audit capabilities

The remote Tkinter interface uses Nmap in four sequential stages:

1. **TCP port discovery:** Quick mode scans the top 100 ports, Standard scans the top 1,000, Full scans all TCP ports, and Intensive uses Nmap's `-A` option with the top 1,000 ports.
2. **Service-version detection:** runs Nmap version detection against the top 100 ports.
3. **OS fingerprinting:** runs Nmap OS detection with `-O` and `--osscan-guess`.
4. **NSE probes:** invokes `ftp-anon`, `http-default-accounts`, and `smb-vuln-ms17-010` against the top 20 ports.

The resulting output is matched against small, hard-coded Python dictionaries for selected ports, service-version strings, and OS fingerprints. Findings are grouped as High, Medium, or Informational. The interface supports mitigation summaries and TXT/HTML report export.

### Important remote-scanning limitations

- An open port alone does not confirm the vulnerability or weakness associated with that service. For example, an open SMB port does not by itself prove MS17-010 exposure.
- Service and OS matching relies on static string rules. Version banners can be incomplete, misleading, or backported by vendors.
- The current finding parser explicitly interprets the anonymous-FTP script result. Although the HTTP default-account and SMB MS17-010 scripts are invoked, their results are not currently converted into dedicated findings by the parser.
- CVSS-like values shown in the static rule database are hard-coded reference values, not scores calculated from verified target-specific vulnerability evidence.
- The remote risk score is a prototype prioritization indicator, not a calibrated probability of compromise.

## Technology stack

- Python 3
- Tkinter and ttk
- Nmap
- Linux command-line utilities: `find`, `ps`, and `sudo`
- Python standard library: `subprocess`, `threading`, `os`, and `datetime`

## Setup and execution

### Prerequisites

- A Linux environment with Python 3.
- Tkinter support for Python.
- Nmap installed for the remote audit interface.

On Debian/Ubuntu-based systems, the common packages can be installed with:

```bash
sudo apt update
sudo apt install python3 python3-tk nmap
```

### Run the local audit

```bash
python3 privilege_audit_gui.py
```

Run the application as a normal user first. Access restrictions may limit filesystem visibility. Avoid running it with elevated privileges unless you understand how that changes the checks, especially the current-user writable-path and `/etc/passwd` checks.

### Run the remote audit

```bash
python3 remote_audit_gui.py
```

Enter an IP address or hostname you are authorized to assess, select a scan mode, and start the scan. Nmap must be available in the scanner host's PATH. Some Nmap scan features may require elevated privileges or platform-specific permissions.

## Application screenshots and demonstration

The following captures document the two scanner interfaces, representative findings, the summary dialog, mitigation guidance, and the generated HTML report. The lab target identifier has been redacted from the public-facing remote-scan and report captures.

### Remote Nmap-based scanner

The remote scanner presents categorized network-service findings, including the service/port information used by its rule-based assessment.

![Remote scanner findings](screenshots/remote-scanner-findings.webp)

### Local Linux host audit

The local interface displays filesystem and privilege-related indicators identified on the machine running the audit.

![Local host audit results](screenshots/local-host-audit.webp)

### Mitigation guidance

The mitigation dialog presents defensive recommendations associated with selected findings.

![Privilege audit mitigation summary](screenshots/local.png)

### Scan summary

The summary dialog reports the target scan context, finding-category counts, displayed risk score, and scan duration. These are outputs from the documented lab demonstration, not validated detection-accuracy metrics.

![Remote scan summary](screenshots/scan-summary.webp)

### Exported HTML report

The scanner can export an HTML report containing the scan summary and discovered-port information.

![Generated HTML scan report](screenshots/exported-html-report.webp)

## Original project documents

- [Mini-project report (PDF)](Pratham_MiniProject_Report_202407020505.pdf)
- [Mini-project presentation (PPTX)](Pratham_MiniProject_PPT_202407020505.pptx)

## Repository structure

```text
.
├── privilege_audit_gui.py
├── remote_audit_gui.py
├── screenshots/
│   ├── exported-html-report.webp
│   ├── local-host-audit.webp
│   ├── local.png
│   ├── remote-scanner-findings.webp
│   └── scan-summary.webp
├── Pratham_MiniProject_Report_202407020505.pdf
├── Pratham_MiniProject_PPT_202407020505.pptx
└── README.md
```

## Demonstration note

The previous project README records a Metasploitable2 demonstration with 19 High, 6 Medium, and 4 Informational findings, and a displayed risk score of 10.0/10. These are scenario-specific tool outputs, not a measured detection-accuracy result or an independently validated vulnerability count.

## Responsible use

Use the remote scanner only against systems you own or have explicit authorization to assess. Start with a lab target, confirm findings independently, and review the proposed mitigations before applying changes. The tool is designed for educational security auditing and defensive assessment, not exploitation.

## Author

**Pratham Solanki**  
B.Tech Computer Science and Engineering (Cybersecurity)  
Karnavati University
