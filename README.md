# Linux-Privilege-Escalation-Scanner
Automated GUI-based Linux Privilege Escalation Risk Detection Tool (Local + Remote Scanner)
# 🔐 Automated Linux Privilege Escalation Risk Detection Tool

## 📌 Overview
This project is a GUI-based cybersecurity tool designed to detect privilege escalation vulnerabilities in Linux systems.

It consists of:
- 🖥️ Local Audit Tool (Kali Linux)
- 🌐 Remote Network Scanner (Nmap-based)

---

## 🚀 Features
- Detects SUID/SGID binaries
- Finds world-writable files
- Cron job misconfiguration detection
- CVE + CVSS based risk scoring
- GUI using Tkinter
- One-click HTML report generation
- Remote scanning without SSH

---

## 🛠️ Tech Stack
- Python 3
- Tkinter
- Nmap
- Linux Shell Commands

---

## 🧪 Demo
- Tested on Metasploitable2
- Found:
  - 19 HIGH vulnerabilities
  - 6 MEDIUM
  - 4 INFO
- Risk Score: 10.0 / 10 (CRITICAL)

---

## 📊 Architecture
Local Tool → File System + Process Scan  
Remote Tool → Nmap → CVE Mapping → Risk Engine  

---

## 📁 Project Structure
├── privilege_audit_gui.py
├── remote_audit_gui.py
├── report/
├── ppt/
├── screenshots/
└── README.md

---

## 🔮 Future Improvements
- NVD API integration
- SSH authenticated scanning
- Web-based dashboard
- Continuous monitoring

---

## 👨‍💻 Author
Pratham Solanki  
B.Tech CSE (Cybersecurity)

---

## ⚠️ Disclaimer
This tool is for educational and ethical testing purposes only.
