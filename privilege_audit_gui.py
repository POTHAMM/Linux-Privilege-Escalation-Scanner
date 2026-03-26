import tkinter as tk
from tkinter import ttk, messagebox, filedialog
import subprocess
import os
from datetime import datetime

# ================= MAIN WINDOW =================
root = tk.Tk()
root.title("Privilege Escalation Audit Tool")
root.geometry("1000x680")

# Center the window on screen
root.update_idletasks()
x = (root.winfo_screenwidth() // 2) - (1000 // 2)
y = (root.winfo_screenheight() // 2) - (680 // 2)
root.geometry(f"1000x680+{x}+{y}")

style = ttk.Style()
style.theme_use("clam")
style.configure("Treeview.Heading", font=("Helvetica", 10, "bold"))
style.configure("Treeview", rowheight=24, font=("Helvetica", 10))

# ================= VARIABLES =================
high_count   = tk.IntVar(value=0)
medium_count = tk.IntVar(value=0)
info_count   = tk.IntVar(value=0)

# ================= STATUS BAR =================
status_text = tk.StringVar(value="Ready")
status_bar = tk.Label(root, textvariable=status_text, bd=1,
                      relief=tk.SUNKEN, anchor=tk.W, font=("Helvetica", 9))
status_bar.pack(side=tk.BOTTOM, fill=tk.X)

def set_status(msg):
    status_text.set(msg)
    root.update_idletasks()

# ================= NOTEBOOK (TABS) =================
notebook = ttk.Notebook(root)
notebook.pack(fill="both", expand=True, padx=10, pady=(10, 5))

def make_tree(parent, columns):
    frame = tk.Frame(parent)
    frame.pack(fill="both", expand=True)
    scrollbar = ttk.Scrollbar(frame, orient="vertical")
    scrollbar.pack(side=tk.RIGHT, fill=tk.Y)
    tree = ttk.Treeview(frame, columns=columns, show="headings",
                        yscrollcommand=scrollbar.set)
    scrollbar.config(command=tree.yview)
    tree.pack(fill="both", expand=True)
    return tree

# ---------- HIGH RISK TAB ----------
high_frame = ttk.Frame(notebook)
notebook.add(high_frame, text="High Risk Programs")
high_tree = make_tree(high_frame, ("Path", "Risk"))
high_tree.heading("Path", text="Full Path")
high_tree.heading("Risk", text="Risk Level")
high_tree.column("Path", width=650)
high_tree.column("Risk", width=150, anchor="center")
high_tree.tag_configure("HIGH", foreground="#cc0000", font=("Helvetica", 10, "bold"))

# ---------- MEDIUM RISK TAB ----------
medium_frame = ttk.Frame(notebook)
notebook.add(medium_frame, text="Medium Findings")
medium_tree = make_tree(medium_frame, ("Finding", "Risk"))
medium_tree.heading("Finding", text="Finding")
medium_tree.heading("Risk", text="Risk Level")
medium_tree.column("Finding", width=650)
medium_tree.column("Risk", width=150, anchor="center")
medium_tree.tag_configure("MEDIUM", foreground="#e07b00", font=("Helvetica", 10, "bold"))

# ---------- INFO TAB ----------
info_frame = ttk.Frame(notebook)
notebook.add(info_frame, text="Info Findings")
info_tree = make_tree(info_frame, ("Finding", "Detail"))
info_tree.heading("Finding", text="Finding")
info_tree.heading("Detail", text="Detail")
info_tree.column("Finding", width=350)
info_tree.column("Detail", width=450)
info_tree.tag_configure("INFO", foreground="#1a5fcc", font=("Helvetica", 10, "bold"))


# ================= AUDIT FUNCTION =================
def run_audit():
    high_tree.delete(*high_tree.get_children())
    medium_tree.delete(*medium_tree.get_children())
    info_tree.delete(*info_tree.get_children())

    high = medium = info = 0
    set_status("Running audit... please wait")

    # -------- HIGH RISK: SUID FILES --------
    try:
        result = subprocess.run(
            ["find", "/", "-perm", "-4000"],
            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
            text=True, timeout=120
        )
        suid_files = result.stdout.splitlines()
        for f in suid_files:
            f = f.strip()
            if f:
                high_tree.insert("", "end", values=(f, "HIGH"), tags=("HIGH",))
        if suid_files:
            high += 1
    except subprocess.TimeoutExpired:
        set_status("SUID scan timed out")
    except Exception as e:
        set_status(f"SUID scan error: {e}")

    # -------- HIGH RISK: SGID FILES --------
    try:
        result = subprocess.run(
            ["find", "/", "-perm", "-2000"],
            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
            text=True, timeout=120
        )
        for f in result.stdout.splitlines():
            f = f.strip()
            if f:
                high_tree.insert("", "end", values=(f, "HIGH - SGID"), tags=("HIGH",))
    except Exception:
        pass

    # -------- MEDIUM RISK: WORLD-WRITABLE FILES --------
    try:
        result = subprocess.run(
            ["find", "/", "-writable", "-not", "-path", "*/proc/*",
             "-not", "-path", "*/sys/*", "-not", "-path", "*/dev/*"],
            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
            text=True, timeout=120
        )
        writable_files = [f.strip() for f in result.stdout.splitlines() if f.strip()]
        if writable_files:
            medium_tree.insert("", "end",
                values=(f"World-writable files detected ({len(writable_files)} files)", "MEDIUM"),
                tags=("MEDIUM",))
            medium += 1
    except subprocess.TimeoutExpired:
        set_status("Writable file scan timed out")
    except Exception as e:
        set_status(f"Writable scan error: {e}")

    # -------- MEDIUM RISK: CRON JOBS --------
    try:
        cron_dirs = ["/etc/cron.d", "/etc/cron.daily", "/etc/cron.weekly",
                     "/etc/cron.monthly", "/var/spool/cron"]
        found_cron = [d for d in cron_dirs if os.path.exists(d)]
        if found_cron:
            medium_tree.insert("", "end",
                values=(f"Cron directories present: {', '.join(found_cron)}", "MEDIUM"),
                tags=("MEDIUM",))
            medium += 1
    except Exception as e:
        set_status(f"Cron check error: {e}")

    # -------- MEDIUM RISK: WRITABLE /etc/passwd --------
    try:
        if os.access("/etc/passwd", os.W_OK):
            medium_tree.insert("", "end",
                values=("/etc/passwd is writable — critical risk!", "MEDIUM"),
                tags=("MEDIUM",))
            medium += 1
    except Exception as e:
        set_status(f"passwd check error: {e}")

    # -------- INFO: ROOT PROCESSES --------
    try:
        result = subprocess.run(
            ["ps", "-u", "root", "-o", "comm="],
            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
        procs  = [p.strip() for p in result.stdout.splitlines() if p.strip()]
        detail = ", ".join(procs[:8]) + ("..." if len(procs) > 8 else "")
        info_tree.insert("", "end", values=("Root processes running", detail), tags=("INFO",))
        info += 1
    except Exception:
        pass

    # -------- INFO: KERNEL VERSION --------
    try:
        kernel = os.uname().release
        info_tree.insert("", "end", values=("Kernel Version", kernel), tags=("INFO",))
        info += 1
    except Exception:
        pass

    # -------- INFO: SUDO VERSION --------
    try:
        result  = subprocess.run(["sudo", "--version"],
                                 stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
        sudo_ver = result.stdout.splitlines()[0] if result.stdout else "Unknown"
        info_tree.insert("", "end", values=("Sudo Version", sudo_ver), tags=("INFO",))
        info += 1
    except Exception:
        pass

    # -------- INFO: CURRENT USER --------
    try:
        user = os.getenv("USER", os.getenv("LOGNAME", "unknown"))
        uid  = os.getuid()
        info_tree.insert("", "end", values=("Current User", f"{user} (UID: {uid})"), tags=("INFO",))
        info += 1
    except Exception:
        pass

    high_count.set(high)
    medium_count.set(medium)
    info_count.set(info)
    set_status("Audit completed")
    messagebox.showinfo("Done", "Audit completed successfully")


# ================= SUMMARY FUNCTION =================
def show_summary():
    messagebox.showinfo("Summary",
        f"High Risk:    {high_count.get()}\n"
        f"Medium Risk:  {medium_count.get()}\n"
        f"Info:         {info_count.get()}")


# ================= MITIGATION FUNCTION =================
def show_mitigation():
    messagebox.showinfo("Mitigation",
        "HIGH — SUID Binaries:\n"
        "  chmod u-s /path/to/binary\n"
        "  Schedule monthly re-audits with: find / -perm -4000\n\n"
        "MEDIUM — World-Writable Files:\n"
        "  chmod o-w /path/to/file\n"
        "  Prioritise /etc, /usr, /var directories\n\n"
        "MEDIUM — Cron Directories:\n"
        "  Ensure no cron script is world-writable\n"
        "  chmod 644 on all cron scripts\n\n"
        "MEDIUM — /etc/passwd:\n"
        "  chmod 644 /etc/passwd\n\n"
        "INFO — Kernel Version:\n"
        "  apt update && apt dist-upgrade\n\n"
        "INFO — Sudo Version:\n"
        "  apt install --only-upgrade sudo")


# ================= CLASSIFICATION BASIS =================
def show_classification():
    messagebox.showinfo("Classification Basis",
        "HIGH (CVSS 7.5–10.0):\n"
        "  Unconditional path to root — one command gives root shell.\n"
        "  Basis: MITRE ATT&CK T1548, GTFOBins database.\n\n"
        "MEDIUM (CVSS 6.1–8.1):\n"
        "  Exploitable only under secondary conditions.\n"
        "  Basis: CIS Benchmark, OWASP Testing Guide.\n\n"
        "INFORMATIONAL:\n"
        "  No direct risk — provides attack surface context.\n"
        "  Basis: NIST SP 800-115.")


# ================= EXPORT REPORT =================
def export_report():
    file_path = filedialog.asksaveasfilename(
        defaultextension=".txt",
        filetypes=[("Text Report", "*.txt"), ("HTML Report", "*.html")])
    if not file_path:
        return
    try:
        if file_path.endswith(".html"):
            _export_html(file_path)
        else:
            _export_txt(file_path)
        messagebox.showinfo("Exported", f"Report saved to:\n{file_path}")
        set_status(f"Report exported: {file_path}")
    except Exception as e:
        messagebox.showerror("Export Error", f"Failed to save report:\n{e}")


def _export_txt(file_path):
    with open(file_path, "w") as f:
        f.write("=" * 60 + "\n")
        f.write("  Privilege Escalation Audit Report\n")
        f.write(f"  Date: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n")
        f.write("=" * 60 + "\n\n")
        f.write(f"SUMMARY\n{'-'*30}\n")
        f.write(f"  High Risk Findings   : {high_count.get()}\n")
        f.write(f"  Medium Risk Findings : {medium_count.get()}\n")
        f.write(f"  Informational        : {info_count.get()}\n\n")

        f.write(f"HIGH RISK — SUID BINARIES\n{'-'*30}\n")
        for item in high_tree.get_children():
            vals = high_tree.item(item)["values"]
            f.write(f"  [{vals[1]}] {vals[0]}\n")
        f.write("\n")

        f.write(f"MEDIUM FINDINGS\n{'-'*30}\n")
        for item in medium_tree.get_children():
            vals = medium_tree.item(item)["values"]
            f.write(f"  [{vals[1]}] {vals[0]}\n")
        f.write("\n")

        f.write(f"INFORMATIONAL FINDINGS\n{'-'*30}\n")
        for item in info_tree.get_children():
            vals = info_tree.item(item)["values"]
            f.write(f"  {vals[0]}: {vals[1]}\n")
        f.write("\n" + "=" * 60 + "\n  End of Report\n" + "=" * 60 + "\n")


def _export_html(file_path):
    def rows(tree):
        return [tree.item(i)["values"] for i in tree.get_children()]

    high_rows = rows(high_tree)
    med_rows  = rows(medium_tree)
    info_rows = rows(info_tree)

    html = f"""<!DOCTYPE html>
<html>
<head>
<meta charset="utf-8">
<title>Privilege Escalation Audit Report</title>
<style>
  body {{ font-family: Arial, sans-serif; background: #1a1a2e; color: #eee; padding: 30px; }}
  h1 {{ color: #e94560; }}
  h2 {{ background: #16213e; padding: 8px; border-left: 4px solid #e94560; }}
  table {{ width: 100%; border-collapse: collapse; margin-bottom: 30px; }}
  th {{ background: #16213e; color: #aaa; padding: 10px; text-align: left; }}
  td {{ padding: 8px 10px; border-bottom: 1px solid #333; }}
  .HIGH   {{ color: #ff4444; font-weight: bold; }}
  .MEDIUM {{ color: #ffaa00; font-weight: bold; }}
  .INFO   {{ color: #4488ff; font-weight: bold; }}
  .summary {{ background: #16213e; padding: 15px; border-radius: 8px; margin-bottom: 30px; }}
</style>
</head>
<body>
<h1>Privilege Escalation Audit Report</h1>
<p>Date: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}</p>
<div class="summary">
  <strong>Summary:</strong>&nbsp;
  <span class="HIGH">High: {high_count.get()}</span> |
  <span class="MEDIUM">Medium: {medium_count.get()}</span> |
  <span class="INFO">Info: {info_count.get()}</span>
</div>
<h2>HIGH RISK — SUID Binaries</h2>
<table><tr><th>Full Path</th><th>Risk Level</th></tr>
{"".join(f'<tr><td>{r[0]}</td><td class="HIGH">{r[1]}</td></tr>' for r in high_rows)}
</table>
<h2>MEDIUM Findings</h2>
<table><tr><th>Finding</th><th>Risk Level</th></tr>
{"".join(f'<tr><td>{r[0]}</td><td class="MEDIUM">{r[1]}</td></tr>' for r in med_rows)}
</table>
<h2>Informational Findings</h2>
<table><tr><th>Finding</th><th>Detail</th></tr>
{"".join(f'<tr><td class="INFO">{r[0]}</td><td>{r[1]}</td></tr>' for r in info_rows)}
</table>
</body></html>"""

    with open(file_path, "w") as f:
        f.write(html)


# ================= BUTTON SECTION =================
btn_frame = tk.Frame(root)
btn_frame.pack(pady=8)
bstyle = {"width": 18, "font": ("Helvetica", 10), "relief": "groove", "cursor": "hand2"}

tk.Button(btn_frame, text="Run Audit",            bg="#cc0000", fg="white",
          command=run_audit,           **bstyle).grid(row=0, column=0, padx=8)
tk.Button(btn_frame, text="Summary",              bg="#333333", fg="white",
          command=show_summary,        **bstyle).grid(row=0, column=1, padx=8)
tk.Button(btn_frame, text="Mitigation",           bg="#e07b00", fg="white",
          command=show_mitigation,     **bstyle).grid(row=0, column=2, padx=8)
tk.Button(btn_frame, text="Classification Basis", bg="#1a6b3c", fg="white",
          command=show_classification, **bstyle).grid(row=0, column=3, padx=8)
tk.Button(btn_frame, text="Export Report",        bg="#1a5fcc", fg="white",
          command=export_report,       **bstyle).grid(row=0, column=4, padx=8)

# ================= SUMMARY BAR =================
summary_frame = tk.Frame(root)
summary_frame.pack(pady=4)

for text, var, color in [("High:", high_count, "red"),
                          ("Medium:", medium_count, "orange"),
                          ("Info:", info_count, "blue")]:
    tk.Label(summary_frame, text=text, fg=color,
             font=("Helvetica", 10, "bold")).pack(side="left", padx=8)
    tk.Label(summary_frame, textvariable=var,
             font=("Helvetica", 10)).pack(side="left", padx=(0, 10))

# ================= START GUI =================
root.mainloop()
