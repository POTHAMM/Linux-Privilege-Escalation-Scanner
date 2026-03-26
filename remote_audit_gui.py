#!/usr/bin/env python3
"""
Automated Linux Privilege Escalation Risk Detection Tool
Remote Edition — Nmap-based scanning with OpenVAS/Nessus-style HTML report

Author : Pratham Solanki
Course : B.Tech CSE (Cybersecurity), 4th Semester
Uni    : Karnavati University
"""

import tkinter as tk
from tkinter import ttk, messagebox, filedialog
import subprocess
import threading
import os
from datetime import datetime

# ══════════════════════════════════════════════════════════════════════
# VULNERABILITY KNOWLEDGE BASE
# ══════════════════════════════════════════════════════════════════════

# Port-based vulnerabilities
VULN_DB = {
    21:   ("FTP Plaintext Protocol",              "HIGH",   "9.1",
           "FTP transmits all data including credentials as cleartext.",
           "Set anonymous_enable=NO in vsftpd.conf. Migrate to SFTP."),
    22:   ("SSH Service Open",                    "INFO",   "N/A",
           "SSH service detected. Check for default/weak credentials.",
           "Enforce key-based authentication. Disable root SSH login."),
    23:   ("Telnet Cleartext Protocol",           "HIGH",   "9.8",
           "Telnet transmits all data including passwords as readable plaintext.",
           "systemctl disable telnet. apt remove telnetd. Use SSH instead."),
    25:   ("SMTP Mail Server",                    "MEDIUM", "6.5",
           "Open SMTP server may allow relay misconfiguration.",
           "Restrict relay. Configure SPF/DKIM/DMARC records."),
    80:   ("HTTP Web Server",                     "MEDIUM", "6.5",
           "Unencrypted HTTP server. Risk depends on hosted application.",
           "Move to HTTPS. Audit all hosted applications regularly."),
    111:  ("RPC Portmapper",                      "HIGH",   "7.5",
           "RPC portmapper enables full service enumeration by attackers.",
           "Block port 111 at firewall. Disable rpcbind if not needed."),
    139:  ("NetBIOS Session Service",             "HIGH",   "8.1",
           "NetBIOS exposes system information and enables network attacks.",
           "Block ports 139/445 at perimeter. Disable NetBIOS over TCP/IP."),
    445:  ("SMB — EternalBlue Attack Surface",    "HIGH",   "9.3",
           "SMB port open. Vulnerable to EternalBlue (MS17-010) and related exploits.",
           "Block at firewall. Disable SMBv1. Apply all Samba patches."),
    512:  ("rexec — Unauthenticated RCE",         "HIGH",   "9.8",
           "rexec allows remote command execution with minimal authentication.",
           "apt remove rsh-server. Block port 512 at firewall."),
    513:  ("rlogin — Trust-Based Login",          "HIGH",   "9.8",
           "rlogin uses trust-based authentication — no password required.",
           "apt remove rsh-server. Block port 513 at firewall."),
    514:  ("rsh — Remote Shell",                  "HIGH",   "9.8",
           "rsh provides remote shell with minimal authentication controls.",
           "apt remove rsh-server. Block port 514 at firewall."),
    1099: ("Java RMI Registry",                   "HIGH",   "9.8",
           "Java RMI enables deserialization attacks leading to RCE.",
           "Disable Java RMI. Block port 1099 at firewall."),
    1524: ("Ingreslock — Direct Root Shell",      "HIGH",   "10.0",
           "Port 1524 is bound directly to /bin/sh. Any TCP connection gets root shell.",
           "Rebuild from clean image. Block at perimeter firewall immediately."),
    2049: ("NFS — No Authentication",             "HIGH",   "7.5",
           "NFS filesystem mountable without authentication.",
           "Restrict NFS exports. Require Kerberos auth. Block port 2049."),
    3306: ("MySQL Exposed to Network",            "HIGH",   "8.8",
           "MySQL root accessible with empty password by default.",
           "bind-address=127.0.0.1 in mysqld.cnf. Run mysql_secure_installation."),
    5432: ("PostgreSQL Database",                 "MEDIUM", "7.5",
           "PostgreSQL may use trust authentication allowing passwordless login.",
           "Edit pg_hba.conf. Require password auth. Restrict remote connections."),
    5900: ("VNC — No Password",                   "HIGH",   "9.8",
           "Full desktop access with no password configured.",
           "Set password: vncpasswd. Block port 5900 in firewall."),
    6000: ("X11 Display Server",                  "HIGH",   "8.8",
           "Remote X11 display enables keystroke capture and screen viewing.",
           "Disable X11 forwarding. Block port 6000 at firewall."),
    6667: ("IRC — UnrealIRCd Backdoor",           "MEDIUM", "6.5",
           "UnrealIRCd contains a known backdoor (CVE-2010-2075).",
           "Remove UnrealIRCd. Block port 6667 at firewall."),
    8009: ("Apache AJP — Ghostcat",               "HIGH",   "9.8",
           "Apache AJP Ghostcat vulnerability allows file read and RCE.",
           "Disable AJP connector. Block port 8009. Upgrade Tomcat."),
    8180: ("Apache Tomcat — Default Credentials", "HIGH",   "8.8",
           "Tomcat manager with default credentials allows WAR deployment = RCE.",
           "Change admin credentials. Restrict manager app access."),
}

# Service version vulnerabilities
VERSION_DB = {
    "vsftpd 2.3.4": ("VSFTPd 2.3.4 Backdoor CVE-2011-2523",       "HIGH",   "10.0",
                     "Planted backdoor opens root shell on port 6200 when triggered.",
                     "Remove and reinstall vsftpd from a trusted source immediately."),
    "samba 3":      ("Samba 3.x RCE CVE-2007-2447",                "HIGH",   "9.8",
                     "Username map script flaw allows unauthenticated RCE as root.",
                     "apt update && apt upgrade samba immediately."),
    "openssh 4":    ("OpenSSH 4.x — Outdated Version",             "MEDIUM", "7.5",
                     "OpenSSH 4.x has multiple user enumeration and other CVEs.",
                     "apt install --only-upgrade openssh-server"),
    "mysql 5.0":    ("MySQL 5.0.x — UDF Injection Possible",       "MEDIUM", "7.5",
                     "MySQL 5.0 allows UDF injection for privilege escalation.",
                     "Upgrade MySQL. Restrict FILE privilege. Use bind-address."),
    "unrealircd":   ("UnrealIRCd Backdoor CVE-2010-2075",          "HIGH",   "10.0",
                     "Backdoor allows remote code execution as the IRCd user.",
                     "Remove UnrealIRCd immediately. Install from verified source."),
}

# OS-based vulnerabilities
OS_DB = {
    "linux 2.6": ("Linux Kernel 2.6 — DirtyCow CVE-2016-5195", "HIGH", "9.3",
                  "Kernel 2.6.x vulnerable to DirtyCow race condition. Any local user can gain root.",
                  "Upgrade kernel: apt update && apt dist-upgrade. Reboot to activate."),
    "ubuntu 8":  ("Ubuntu 8.04 — End of Life", "HIGH", "9.0",
                  "Ubuntu 8.04 is end-of-life since 2013. No security patches available.",
                  "Rebuild from current supported Ubuntu LTS release."),
}


# ══════════════════════════════════════════════════════════════════════
# NMAP RUNNER
# ══════════════════════════════════════════════════════════════════════

def run_nmap(args, target, timeout=120):
    """Execute Nmap command and return stdout."""
    try:
        cmd = ["nmap"] + args + [target]
        r = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                           text=True, timeout=timeout)
        return r.stdout, r.stderr
    except subprocess.TimeoutExpired:
        return "", "Scan timed out"
    except FileNotFoundError:
        return "", "nmap not found — install with: apt install nmap"


def parse_open_ports(nmap_output):
    """Parse open ports from Nmap output."""
    ports = []
    for line in nmap_output.splitlines():
        if "/tcp" in line and "open" in line:
            try:
                port = int(line.split("/")[0].strip())
                ports.append(port)
            except Exception:
                pass
    return ports


def parse_versions(nmap_output):
    """Parse service version strings from Nmap -sV output."""
    versions = {}
    for line in nmap_output.splitlines():
        if "/tcp" in line and "open" in line:
            try:
                port = int(line.split("/")[0].strip())
                versions[port] = line.lower()
            except Exception:
                pass
    return versions


def parse_os(nmap_output):
    """Parse OS fingerprint from Nmap -O output."""
    for line in nmap_output.splitlines():
        if "running:" in line.lower() or "os details:" in line.lower():
            return line.lower()
    return ""


# ══════════════════════════════════════════════════════════════════════
# RISK ANALYSER
# ══════════════════════════════════════════════════════════════════════

def analyze_scan(port_out, ver_out, os_out, sc_out):
    """Analyse all four Nmap phases and return classified findings."""
    findings = {"high": [], "medium": [], "info": []}

    open_ports = parse_open_ports(port_out)
    versions   = parse_versions(ver_out)
    os_str     = parse_os(os_out)

    # Phase 1 & 2: Port + version matching
    for port in open_ports:
        # Check version DB first
        matched_version = False
        for key, (name, sev, cvss, desc, fix) in VERSION_DB.items():
            if port in versions and key in versions[port]:
                tier = "high" if sev == "HIGH" else "medium" if sev == "MEDIUM" else "info"
                findings[tier].append({
                    "id":    f"SVC-{sev[:3]}-PORT{port}",
                    "title": name,
                    "sev":   sev,
                    "cvss":  cvss,
                    "port":  port,
                    "cat":   "Service Version Vulnerability",
                    "desc":  desc,
                    "fix":   fix,
                })
                matched_version = True
                break

        if not matched_version and port in VULN_DB:
            name, sev, cvss, desc, fix = VULN_DB[port]
            tier = "high" if sev == "HIGH" else "medium" if sev == "MEDIUM" else "info"
            findings[tier].append({
                "id":    f"NET-{sev[:3]}-PORT{port}",
                "title": f"Port {port} — {name}",
                "sev":   sev,
                "cvss":  cvss,
                "port":  port,
                "cat":   "Network Service Vulnerability",
                "desc":  desc,
                "fix":   fix,
            })

    # Phase 3: OS matching
    for key, (name, sev, cvss, desc, fix) in OS_DB.items():
        if key in os_str:
            findings["high"].append({
                "id":    f"OS-HIG-EOL",
                "title": name,
                "sev":   sev,
                "cvss":  cvss,
                "port":  "N/A",
                "cat":   "End-of-Life / Vulnerable OS",
                "desc":  desc,
                "fix":   fix,
            })
            break

    # Phase 4: NSE script results
    if "ftp-anon" in sc_out and "Anonymous FTP login allowed" in sc_out:
        findings["high"].append({
            "id":    "SCRIPT-FTP-ANON",
            "title": "Anonymous FTP Login Confirmed",
            "sev":   "HIGH",
            "cvss":  "9.1",
            "port":  21,
            "cat":   "NSE Script Finding",
            "desc":  "Anonymous FTP login confirmed by Nmap ftp-anon script.",
            "fix":   "Set anonymous_enable=NO in /etc/vsftpd.conf. Restart vsftpd.",
        })

    # Info: open port inventory
    findings["info"].append({
        "id":    "INFO-PORTS",
        "title": f"{len(open_ports)} Open TCP Ports Detected",
        "sev":   "INFO",
        "cvss":  "N/A",
        "port":  "Multiple",
        "cat":   "Port Inventory",
        "desc":  f"Open ports: {', '.join(str(p) for p in sorted(open_ports))}",
        "fix":   "Review each open port. Close any unnecessary services.",
    })

    if os_str:
        findings["info"].append({
            "id":    "INFO-OS",
            "title": "OS Fingerprint Detected",
            "sev":   "INFO",
            "cvss":  "N/A",
            "port":  "N/A",
            "cat":   "System Information",
            "desc":  f"OS: {os_str}",
            "fix":   "Keep OS fully patched. Upgrade EOL systems.",
        })

    return findings


# ══════════════════════════════════════════════════════════════════════
# HTML REPORT GENERATOR
# ══════════════════════════════════════════════════════════════════════

def generate_html_report(target, findings, scan_time, duration):
    high   = findings["high"]
    medium = findings["medium"]
    info   = findings["info"]
    total  = len(high) + len(medium) + len(info)

    risk_score = min(10.0, round(len(high) * 1.0 + len(medium) * 0.4 + len(info) * 0.1, 1))
    if len(high) >= 5:
        risk_score = min(10.0, risk_score + 2.0)
    risk_score = min(10.0, risk_score)

    risk_label = "CRITICAL" if risk_score >= 9 else "HIGH" if risk_score >= 7 else \
                 "MEDIUM" if risk_score >= 4 else "LOW"
    risk_color = "#c0392b" if risk_score >= 7 else "#e67e22" if risk_score >= 4 else "#27ae60"

    def card(f):
        colors = {"HIGH": "#c0392b", "MEDIUM": "#e67e22", "INFO": "#2980b9"}
        c = colors.get(f["sev"], "#888")
        desc = f["desc"].replace("\n", "<br>")
        fix  = f["fix"].replace("\n", "<br>")
        return f"""
        <div style="background:#161b22;border:1px solid #30363d;border-radius:10px;
                    margin-bottom:14px;overflow:hidden;">
          <div style="padding:14px 20px;background:#21262d;border-left:5px solid {c};">
            <span style="background:{c};color:white;font-size:11px;font-weight:700;
                         padding:2px 9px;border-radius:4px;">{f["sev"]}</span>
            &nbsp;<strong style="font-size:15px;">{f["title"]}</strong>
            <div style="margin-top:8px;font-size:12px;color:#8b949e;">
              🔖 {f["id"]} &nbsp;|&nbsp; 📁 {f["cat"]} &nbsp;|&nbsp;
              📊 CVSS: <strong>{f["cvss"]}</strong> &nbsp;|&nbsp; Port: {f["port"]}
            </div>
          </div>
          <div style="padding:18px 20px;">
            <div style="font-size:11px;font-weight:700;text-transform:uppercase;
                        letter-spacing:1.5px;color:#8b949e;margin-bottom:6px;">Description</div>
            <p style="color:#8b949e;font-size:14px;line-height:1.7;margin-bottom:14px;">{desc}</p>
            <div style="font-size:11px;font-weight:700;text-transform:uppercase;
                        letter-spacing:1.5px;color:#3fb950;margin-bottom:6px;">Mitigation</div>
            <div style="background:rgba(63,185,80,0.08);border:1px solid rgba(63,185,80,0.25);
                        border-radius:6px;padding:12px 16px;font-size:13px;
                        font-family:'Courier New',monospace;color:#7ee787;line-height:1.8;">{fix}</div>
          </div>
        </div>"""

    all_cards = "".join(card(f) for f in high + medium + info)
    h_pct = int(len(high) / max(total, 1) * 100)
    m_pct = int(len(medium) / max(total, 1) * 100)
    i_pct = 100 - h_pct - m_pct

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<title>Privilege Escalation Audit — {target}</title>
<style>
  * {{ box-sizing:border-box; margin:0; padding:0; }}
  body {{ font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Arial,sans-serif;
         background:#0d1117; color:#e6edf3; line-height:1.6; }}
</style>
</head>
<body>
<!-- HEADER -->
<div style="background:linear-gradient(135deg,#0d1117,#1a1f2e,#0d1117);
            border-bottom:2px solid #58a6ff;padding:40px 60px;">
  <div style="color:#58a6ff;font-size:13px;font-weight:600;letter-spacing:3px;
              text-transform:uppercase;margin-bottom:12px;">🔒 Privilege Escalation Audit Report</div>
  <h1 style="font-size:30px;margin-bottom:6px;">Security Audit: {target}</h1>
  <div style="color:#8b949e;font-size:14px;">
    Automated Linux Privilege Escalation Risk Detection &nbsp;|&nbsp;
    {scan_time} &nbsp;|&nbsp; Duration: {duration}s
  </div>
  <!-- Stats -->
  <div style="display:grid;grid-template-columns:repeat(4,1fr);gap:20px;margin-top:30px;">
    <div style="background:#161b22;border:1px solid #30363d;border-radius:8px;
                padding:16px;text-align:center;">
      <div style="font-size:30px;font-weight:700;color:{risk_color};">{risk_score}</div>
      <div style="color:#8b949e;font-size:12px;text-transform:uppercase;">Risk Score / 10</div>
      <div style="color:{risk_color};font-weight:700;font-size:14px;">{risk_label}</div>
    </div>
    <div style="background:#161b22;border:1px solid #30363d;border-radius:8px;
                padding:16px;text-align:center;">
      <div style="font-size:30px;font-weight:700;color:#c0392b;">{len(high)}</div>
      <div style="color:#8b949e;font-size:12px;text-transform:uppercase;">High Severity</div>
    </div>
    <div style="background:#161b22;border:1px solid #30363d;border-radius:8px;
                padding:16px;text-align:center;">
      <div style="font-size:30px;font-weight:700;color:#e67e22;">{len(medium)}</div>
      <div style="color:#8b949e;font-size:12px;text-transform:uppercase;">Medium Severity</div>
    </div>
    <div style="background:#161b22;border:1px solid #30363d;border-radius:8px;
                padding:16px;text-align:center;">
      <div style="font-size:30px;font-weight:700;color:#2980b9;">{len(info)}</div>
      <div style="color:#8b949e;font-size:12px;text-transform:uppercase;">Informational</div>
    </div>
  </div>
</div>

<!-- MAIN -->
<div style="max-width:1100px;margin:0 auto;padding:40px 30px;">

  <!-- Risk bar -->
  <div style="background:#161b22;border:1px solid #30363d;border-radius:10px;
              padding:24px 30px;margin-bottom:36px;">
    <h2 style="color:#58a6ff;font-size:18px;margin-bottom:18px;">Risk Distribution</h2>
    <div style="display:flex;height:14px;border-radius:7px;overflow:hidden;margin-bottom:14px;">
      <div style="background:#c0392b;flex:{max(h_pct,1)};"></div>
      <div style="background:#e67e22;flex:{max(m_pct,1)};"></div>
      <div style="background:#2980b9;flex:{max(i_pct,1)};"></div>
    </div>
    <div style="display:flex;gap:24px;font-size:13px;">
      <span>🔴 High ({len(high)})</span>
      <span>🟠 Medium ({len(medium)})</span>
      <span>🔵 Info ({len(info)})</span>
      <span>Total: {total} findings</span>
    </div>
  </div>

  <!-- Scan metadata -->
  <table style="width:100%;border-collapse:collapse;margin-bottom:36px;">
    <tr>
      <th style="background:#21262d;color:#8b949e;padding:10px;text-align:left;
                 font-size:11px;text-transform:uppercase;border:1px solid #30363d;">Field</th>
      <th style="background:#21262d;color:#8b949e;padding:10px;text-align:left;
                 font-size:11px;text-transform:uppercase;border:1px solid #30363d;">Value</th>
      <th style="background:#21262d;color:#8b949e;padding:10px;text-align:left;
                 font-size:11px;text-transform:uppercase;border:1px solid #30363d;">Field</th>
      <th style="background:#21262d;color:#8b949e;padding:10px;text-align:left;
                 font-size:11px;text-transform:uppercase;border:1px solid #30363d;">Value</th>
    </tr>
    <tr>
      <td style="padding:10px;border:1px solid #30363d;">Target IP</td>
      <td style="padding:10px;border:1px solid #30363d;">{target}</td>
      <td style="padding:10px;border:1px solid #30363d;">Scan Time</td>
      <td style="padding:10px;border:1px solid #30363d;">{scan_time}</td>
    </tr>
    <tr style="background:#161b22;">
      <td style="padding:10px;border:1px solid #30363d;">Total Findings</td>
      <td style="padding:10px;border:1px solid #30363d;">{total}</td>
      <td style="padding:10px;border:1px solid #30363d;">Duration</td>
      <td style="padding:10px;border:1px solid #30363d;">{duration} seconds</td>
    </tr>
    <tr>
      <td style="padding:10px;border:1px solid #30363d;">Tool</td>
      <td style="padding:10px;border:1px solid #30363d;">Linux PrivEsc Audit Tool — Remote Edition</td>
      <td style="padding:10px;border:1px solid #30363d;">Author</td>
      <td style="padding:10px;border:1px solid #30363d;">Pratham Solanki, Karnavati University</td>
    </tr>
  </table>

  <!-- Section: HIGH -->
  <div style="display:flex;align-items:center;gap:12px;padding:14px 20px;
              border-radius:8px;margin:30px 0 16px;background:rgba(192,57,43,0.15);
              border-left:4px solid #c0392b;font-size:17px;font-weight:700;color:#ff6b6b;">
    🔴 High Severity Findings
    <span style="background:rgba(255,255,255,0.1);border-radius:20px;
                 padding:2px 10px;font-size:13px;">{len(high)}</span>
  </div>
  {"".join(card(f) for f in high) if high else
   '<p style="color:#8b949e;padding:20px;">No high severity findings.</p>'}

  <!-- Section: MEDIUM -->
  <div style="display:flex;align-items:center;gap:12px;padding:14px 20px;
              border-radius:8px;margin:30px 0 16px;background:rgba(230,126,34,0.15);
              border-left:4px solid #e67e22;font-size:17px;font-weight:700;color:#ffa94d;">
    🟠 Medium Severity Findings
    <span style="background:rgba(255,255,255,0.1);border-radius:20px;
                 padding:2px 10px;font-size:13px;">{len(medium)}</span>
  </div>
  {"".join(card(f) for f in medium) if medium else
   '<p style="color:#8b949e;padding:20px;">No medium severity findings.</p>'}

  <!-- Section: INFO -->
  <div style="display:flex;align-items:center;gap:12px;padding:14px 20px;
              border-radius:8px;margin:30px 0 16px;background:rgba(41,128,185,0.15);
              border-left:4px solid #2980b9;font-size:17px;font-weight:700;color:#74b9ff;">
    🔵 Informational Findings
    <span style="background:rgba(255,255,255,0.1);border-radius:20px;
                 padding:2px 10px;font-size:13px;">{len(info)}</span>
  </div>
  {"".join(card(f) for f in info) if info else
   '<p style="color:#8b949e;padding:20px;">No informational findings.</p>'}

</div>

<!-- FOOTER -->
<div style="text-align:center;padding:30px;color:#8b949e;font-size:12px;
            border-top:1px solid #30363d;margin-top:40px;">
  Generated by Automated Linux Privilege Escalation Risk Detection Tool &nbsp;|&nbsp;
  Pratham Solanki — B.Tech CSE (Cybersecurity), Karnavati University &nbsp;|&nbsp; {scan_time}
</div>
</body></html>"""


# ══════════════════════════════════════════════════════════════════════
# MAIN GUI
# ══════════════════════════════════════════════════════════════════════

class RemoteAuditApp:
    def __init__(self, root):
        self.root     = root
        self.root.title("Linux PrivEsc Audit Tool — Remote Edition")
        self.root.geometry("1100x760")

        # Center
        self.root.update_idletasks()
        x = (self.root.winfo_screenwidth()  // 2) - 550
        y = (self.root.winfo_screenheight() // 2) - 380
        self.root.geometry(f"1100x760+{x}+{y}")

        style = ttk.Style()
        style.theme_use("clam")
        style.configure("Treeview.Heading", font=("Helvetica", 10, "bold"))
        style.configure("Treeview", rowheight=26, font=("Helvetica", 10))

        self.findings  = {"high": [], "medium": [], "info": []}
        self.scan_time = ""
        self.duration  = 0
        self.target    = ""

        self._build_ui()

    def _build_ui(self):
        # ── Connection panel ──────────────────────────────────────────
        conn = tk.LabelFrame(self.root, text=" Target Configuration ",
                             font=("Helvetica", 10, "bold"), padx=10, pady=8)
        conn.pack(fill="x", padx=12, pady=(10, 4))

        self.ip_var   = tk.StringVar(value="192.168.214.130")
        self.mode_var = tk.StringVar(value="standard")

        tk.Label(conn, text="Target IP:", font=("Helvetica", 9)).grid(
            row=0, column=0, padx=(10,2), sticky="e")
        tk.Entry(conn, textvariable=self.ip_var, width=18).grid(
            row=0, column=1, padx=(0,16))

        tk.Label(conn, text="Scan Mode:", font=("Helvetica", 9)).grid(
            row=0, column=2, padx=(10,2), sticky="e")
        modes = [("Quick (top 100)", "quick"), ("Standard (top 1000)", "standard"),
                 ("Full (all ports)", "full"),  ("Intensive", "intensive")]
        for i, (label, val) in enumerate(modes):
            tk.Radiobutton(conn, text=label, variable=self.mode_var, value=val,
                           font=("Helvetica", 9)).grid(row=0, column=3+i, padx=6)

        # ── Results notebook ──────────────────────────────────────────
        self.nb = ttk.Notebook(self.root)
        self.nb.pack(fill="both", expand=True, padx=12, pady=4)

        self.high_tree   = self._make_tab("🔴 High Risk",
                                          ["ID", "Title", "CVSS", "Port"])
        self.medium_tree = self._make_tab("🟠 Medium Findings",
                                          ["ID", "Title", "CVSS", "Port"])
        self.info_tree   = self._make_tab("🔵 Info Findings",
                                          ["Finding", "Detail"])

        self.high_tree.tag_configure("HIGH",   foreground="#cc0000",
                                     font=("Helvetica", 10, "bold"))
        self.medium_tree.tag_configure("MEDIUM", foreground="#e07b00",
                                       font=("Helvetica", 10, "bold"))
        self.info_tree.tag_configure("INFO",   foreground="#1a5fcc",
                                     font=("Helvetica", 10, "bold"))

        # ── Buttons ───────────────────────────────────────────────────
        btn = tk.Frame(self.root)
        btn.pack(pady=6)
        bs = dict(font=("Helvetica", 10, "bold"), width=17,
                  relief="groove", cursor="hand2", pady=4)
        tk.Button(btn, text="🚀 Start Remote Scan", bg="#8b0000", fg="white",
                  command=self._start_scan,     **bs).grid(row=0, column=0, padx=8)
        tk.Button(btn, text="📋 Summary",          bg="#333",    fg="white",
                  command=self._show_summary,   **bs).grid(row=0, column=1, padx=8)
        tk.Button(btn, text="🛡 Mitigation",        bg="#e07b00", fg="white",
                  command=self._show_mitigation,**bs).grid(row=0, column=2, padx=8)
        tk.Button(btn, text="📄 Export HTML",       bg="#155a8a", fg="white",
                  command=self._export_html,    **bs).grid(row=0, column=3, padx=8)
        tk.Button(btn, text="💾 Export TXT",        bg="#1a6b3c", fg="white",
                  command=self._export_txt,     **bs).grid(row=0, column=4, padx=8)

        # ── Counter bar ───────────────────────────────────────────────
        self.high_var   = tk.IntVar(value=0)
        self.medium_var = tk.IntVar(value=0)
        self.info_var   = tk.IntVar(value=0)

        cb = tk.Frame(self.root)
        cb.pack(pady=2)
        for text, var, color in [("High:", self.high_var, "red"),
                                   ("Medium:", self.medium_var, "orange"),
                                   ("Info:", self.info_var, "blue")]:
            tk.Label(cb, text=text, fg=color,
                     font=("Helvetica", 10, "bold")).pack(side="left", padx=8)
            tk.Label(cb, textvariable=var,
                     font=("Helvetica", 10)).pack(side="left", padx=(0, 10))

        # ── Status bar ────────────────────────────────────────────────
        self.status_var = tk.StringVar(
            value="Ready — Enter target IP and click Start Remote Scan")
        tk.Label(self.root, textvariable=self.status_var, bd=1,
                 relief=tk.SUNKEN, anchor=tk.W,
                 font=("Helvetica", 9)).pack(side=tk.BOTTOM, fill=tk.X)

    def _make_tab(self, title, cols):
        frame = ttk.Frame(self.nb)
        self.nb.add(frame, text=title)
        sb   = ttk.Scrollbar(frame, orient="vertical")
        sb.pack(side=tk.RIGHT, fill=tk.Y)
        tree = ttk.Treeview(frame, columns=cols, show="headings",
                            yscrollcommand=sb.set)
        sb.config(command=tree.yview)
        widths = {4: [200, 480, 70, 80], 2: [380, 520]}
        for i, col in enumerate(cols):
            w = widths[len(cols)][i]
            tree.heading(col, text=col)
            tree.column(col, width=w, anchor="w")
        tree.pack(fill="both", expand=True)
        return tree

    def _set_status(self, msg):
        self.status_var.set(msg)
        self.root.update_idletasks()

    # ── SCAN ──────────────────────────────────────────────────────────
    def _start_scan(self):
        target = self.ip_var.get().strip()
        if not target:
            messagebox.showerror("Error", "Please enter a target IP address.")
            return
        self.target = target
        threading.Thread(target=self._run_scan, args=(target,), daemon=True).start()

    def _run_scan(self, target):
        mode = self.mode_var.get()
        for tree in [self.high_tree, self.medium_tree, self.info_tree]:
            tree.delete(*tree.get_children())

        start          = datetime.now()
        self.scan_time = start.strftime("%Y-%m-%d %H:%M:%S")

        # Phase 1: Port scan
        self._set_status("Phase 1/4: TCP port scan...")
        port_args = {
            "quick":     ["--top-ports", "100",  "--open"],
            "standard":  ["--top-ports", "1000", "--open"],
            "full":      ["-p-",                 "--open"],
            "intensive": ["-A", "--top-ports",   "1000"],
        }.get(mode, ["--top-ports", "1000", "--open"])

        port_out, _ = run_nmap(port_args, target, timeout=300)

        # Phase 2: Version detection
        self._set_status("Phase 2/4: Service version detection...")
        ver_out, _  = run_nmap(["-sV", "--version-intensity", "5",
                                 "--top-ports", "100"], target, timeout=120)

        # Phase 3: OS fingerprinting
        self._set_status("Phase 3/4: OS fingerprinting...")
        os_out, _   = run_nmap(["-O", "--osscan-guess"], target, timeout=60)

        # Phase 4: NSE scripts
        self._set_status("Phase 4/4: NSE vulnerability scripts...")
        sc_out, _   = run_nmap(["--script=ftp-anon,http-default-accounts,"
                                 "smb-vuln-ms17-010", "--top-ports", "20"],
                                target, timeout=90)

        self.findings = analyze_scan(port_out, ver_out, os_out, sc_out)
        self.duration = (datetime.now() - start).seconds

        self.root.after(0, self._populate_results)

    def _populate_results(self):
        high   = self.findings["high"]
        medium = self.findings["medium"]
        info   = self.findings["info"]

        for f in high:
            self.high_tree.insert("", "end",
                values=(f["id"], f["title"], f["cvss"], f["port"]),
                tags=("HIGH",))

        for f in medium:
            self.medium_tree.insert("", "end",
                values=(f["id"], f["title"], f["cvss"], f["port"]),
                tags=("MEDIUM",))

        for f in info:
            self.info_tree.insert("", "end",
                values=(f["title"], f["desc"][:80]),
                tags=("INFO",))

        self.high_var.set(len(high))
        self.medium_var.set(len(medium))
        self.info_var.set(len(info))

        self._set_status(
            f"Scan complete — {self.target} — "
            f"High: {len(high)}  Medium: {len(medium)}  Info: {len(info)}  "
            f"({self.duration}s)")

        messagebox.showinfo("Scan Complete",
            f"Audit of {self.target} completed!\n\n"
            f"High:   {len(high)}\n"
            f"Medium: {len(medium)}\n"
            f"Info:   {len(info)}\n\n"
            f"Duration: {self.duration} seconds")

    # ── ACTIONS ───────────────────────────────────────────────────────
    def _show_summary(self):
        h = len(self.findings["high"])
        m = len(self.findings["medium"])
        i = len(self.findings["info"])
        messagebox.showinfo("Scan Summary",
            f"Target:         {self.target}\n"
            f"Scanned:        {self.scan_time}\n\n"
            f"High Risk:      {h}\n"
            f"Medium Risk:    {m}\n"
            f"Informational:  {i}\n"
            f"Total Findings: {h+m+i}\n\n"
            f"Duration: {self.duration} seconds")

    def _show_mitigation(self):
        msgs = []
        for f in self.findings["high"][:5]:
            msgs.append(f"[HIGH] {f['title'][:50]}\n  → {f['fix'][:80]}")
        for f in self.findings["medium"]:
            msgs.append(f"[MEDIUM] {f['title'][:50]}\n  → {f['fix'][:80]}")
        if not msgs:
            msgs = ["Run a scan first to see mitigation recommendations."]
        messagebox.showinfo("Mitigation Summary", "\n\n".join(msgs[:8]))

    def _export_html(self):
        path = filedialog.asksaveasfilename(
            defaultextension=".html",
            filetypes=[("HTML Report", "*.html")],
            initialfile=f"scan_{self.target}_{datetime.now().strftime('%Y%m%d_%H%M%S')}.html")
        if not path:
            return
        html = generate_html_report(self.target, self.findings,
                                    self.scan_time, self.duration)
        with open(path, "w") as f:
            f.write(html)
        messagebox.showinfo("Exported", f"HTML report saved to:\n{path}")
        self._set_status(f"HTML report exported: {path}")

    def _export_txt(self):
        path = filedialog.asksaveasfilename(
            defaultextension=".txt",
            filetypes=[("Text Report", "*.txt")],
            initialfile=f"scan_{self.target}_{datetime.now().strftime('%Y%m%d_%H%M%S')}.txt")
        if not path:
            return
        with open(path, "w") as f:
            f.write("=" * 70 + "\n")
            f.write("  LINUX PRIVILEGE ESCALATION AUDIT REPORT — REMOTE EDITION\n")
            f.write(f"  Target  : {self.target}\n")
            f.write(f"  Scanned : {self.scan_time}\n")
            f.write(f"  Duration: {self.duration}s\n")
            f.write("=" * 70 + "\n\n")
            for sev, key in [("HIGH", "high"), ("MEDIUM", "medium"), ("INFO", "info")]:
                f.write(f"\n{'─'*70}\n{sev} FINDINGS ({len(self.findings[key])})\n{'─'*70}\n")
                for fi in self.findings[key]:
                    f.write(f"\n[{fi['id']}]\n")
                    f.write(f"Title      : {fi['title']}\n")
                    f.write(f"CVSS Score : {fi['cvss']}\n")
                    f.write(f"Port       : {fi['port']}\n")
                    f.write(f"Category   : {fi['cat']}\n")
                    f.write(f"Description: {fi['desc'][:300]}\n")
                    f.write(f"Mitigation : {fi['fix']}\n")
            f.write("\n" + "=" * 70 + "\n")
            f.write("  End of Report — Pratham Solanki, Karnavati University\n")
            f.write("=" * 70 + "\n")
        messagebox.showinfo("Exported", f"TXT report saved to:\n{path}")
        self._set_status(f"TXT report exported: {path}")


# ══════════════════════════════════════════════════════════════════════
# LAUNCH
# ══════════════════════════════════════════════════════════════════════
root = tk.Tk()
app  = RemoteAuditApp(root)
root.mainloop()
