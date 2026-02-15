import os
import hashlib
import tkinter as tk
from tkinter import filedialog, messagebox, scrolledtext, simpledialog
from watchdog.observers import Observer
from watchdog.events import FileSystemEventHandler
import threading
import time

# Global variables
virus_signatures = set()
realtime_observer = None
realtime_active = False

# Load virus signatures
def load_signatures():
    sigs = set()
    if os.path.exists("virus_signatures.txt"):
        with open("virus_signatures.txt") as f:
            for line in f:
                sigs.add(line.strip())
    return sigs

virus_signatures = load_signatures()

# Calculate MD5
def get_md5(file_path):
    try:
        h = hashlib.md5()
        with open(file_path, "rb") as f:
            for chunk in iter(lambda: f.read(4096), b""):
                h.update(chunk)
        return h.hexdigest()
    except:
        return None

# File scanner
def scan_file(file_path):
    try:
        # Skip system and trusted directories
        skip_dirs = [".vscode", "AppData", "Program Files", "Windows"]
        if any(skip in file_path for skip in skip_dirs):
            return False
        
        md5 = get_md5(file_path)
        if md5 in virus_signatures:
            return True

        # Only flag executable files with suspicious size + specific criteria
        if file_path.lower().endswith(('.exe', '.bat', '.vbs')):
            size = os.path.getsize(file_path)
            if size < 15000 and size > 100:  # Not empty, not too large
                return True
        
        return False
    except:
        return False

# Directory scan
def scan_directory(path):
    infected = []
    for root, dirs, files in os.walk(path):
        for file in files:
            full_path = os.path.join(root, file)
            if scan_file(full_path):
                infected.append(full_path)
    return infected


# Quarantine / delete helpers
def ensure_quarantine_dir():
    qdir = os.path.join(os.getcwd(), "quarantine")
    try:
        os.makedirs(qdir, exist_ok=True)
    except:
        pass
    return qdir

def quarantine_file(file_path):
    qdir = ensure_quarantine_dir()
    base = os.path.basename(file_path)
    ts = time.strftime("%Y%m%d_%H%M%S")
    new_name = f"{ts}_{base}"
    dest = os.path.join(qdir, new_name)
    try:
        os.replace(file_path, dest)
        with open("malware_log.txt", "a") as f:
            f.write(f"{time.ctime()}\tQUARANTINE\t{file_path}\t{dest}\n")
        return True
    except Exception:
        return False

def restore_from_quarantine(quarantined_path, original_path):
    """Restore a file from quarantine to its original location"""
    try:
        # Create directory if it doesn't exist
        original_dir = os.path.dirname(original_path)
        if not os.path.exists(original_dir):
            os.makedirs(original_dir, exist_ok=True)
        
        os.replace(quarantined_path, original_path)
        with open("malware_log.txt", "a") as f:
            f.write(f"{time.ctime()}\tRESTORED\t{quarantined_path}\t{original_path}\n")
        return True
    except Exception as e:
        return False

def delete_file(file_path):
    try:
        os.remove(file_path)
        with open("malware_log.txt", "a") as f:
            f.write(f"{time.ctime()}\tDELETE\t{file_path}\n")
        return True
    except Exception:
        return False

# Real-time handler
class RealTimeHandler(FileSystemEventHandler):
    excluded = [".vscode", "AppData\\Local\\Microsoft\\Edge", "Program Files", "System32", "SysWOW64"]
    
    def should_skip(self, path):
        return any(exc.lower() in path.lower() for exc in self.excluded)
    
    def on_created(self, event):
        if not event.is_directory and not self.should_skip(event.src_path):
            output.insert(tk.END, f"[📄] File Created: {os.path.basename(event.src_path)}\n")
            output.see(tk.END)
            app.update()
            if scan_file(event.src_path):
                show_alert(event.src_path)

    def on_modified(self, event):
        if not event.is_directory and not self.should_skip(event.src_path):
            if scan_file(event.src_path):
                output.insert(tk.END, f"[⚠️ MODIFIED] Suspicious: {os.path.basename(event.src_path)}\n")
                output.see(tk.END)
                app.update()
                show_alert(event.src_path)

# Alert function with desktop notification and action prompt
def show_alert(file):
    output.insert(tk.END, f"\n['🚨 MALWARE ALERT'] {file}\n")
    output.see(tk.END)
    app.update()
    
    # Show alert with options
    result = messagebox.askyesnocancel("🚨 THREAT DETECTED!", 
        f"File: {os.path.basename(file)}\n\n[Yes] Quarantine | [No] Delete | [Cancel] Ignore")
    
    if result is None:
        output.insert(tk.END, "[⏭️ IGNORED] Threat ignored by user\n\n")
        return
    
    success, action = (quarantine_file(file), "QUARANTINED") if result else (delete_file(file), "DELETED")
    status = f"✓ {action}" if success else "❌ FAILED"
    output.insert(tk.END, f"[{status}] {os.path.basename(file)}\n\n")
    output.see(tk.END)

# Start real-time protection (system-wide)
def start_realtime():
    global realtime_observer, realtime_active
    if realtime_active:
        messagebox.showwarning("Active", "Real-time scanning already running!")
        return
    
    paths = [p for p in ["C:\\Users", "C:\\Windows", "C:\\Program Files", "C:\\ProgramData", "C:\\Temp"] if os.path.exists(p)]
    if not paths: paths = ["C:\\"]
    
    handler = RealTimeHandler()
    realtime_observer = Observer()
    for p in paths:
        realtime_observer.schedule(handler, p, recursive=True)
    
    realtime_observer.start()
    realtime_active = True
    
    output.insert(tk.END, f"\n{'='*70}\n[✓ ACTIVE] Real-Time System Protection Enabled\n{'='*70}\n")
    output.insert(tk.END, f"[⏰] Start: {time.strftime('%Y-%m-%d %H:%M:%S')}\n")
    output.insert(tk.END, f"[📂] Monitoring {len(paths)} locations\n")
    output.insert(tk.END, f"[📊] Signatures: {len(virus_signatures)}\n")
    output.insert(tk.END, f"[🔴 Status: SCANNING...]\n")
    output.insert(tk.END, f"{'='*70}\n\n")
    output.see(tk.END)
    app.update()
    
    disable_bt.config(state=tk.NORMAL)
    realtime_bt.config(state=tk.DISABLED)

# Stop real-time protection
def stop_realtime():
    global realtime_observer, realtime_active
    if not realtime_active:
        messagebox.showinfo("Info", "Real-time scanning not running")
        return
    
    realtime_observer.stop()
    realtime_observer.join()
    realtime_active = False
    
    output.insert(tk.END, f"[⏹️ STOPPED] Real-Time Protection Disabled\n")
    output.insert(tk.END, f"[⏰] Stop Time: {time.strftime('%Y-%m-%d %H:%M:%S')}\n")
    output.insert(tk.END, f"{'='*70}\n\n")
    output.see(tk.END)
    messagebox.showinfo("✓ Disabled", "Real-time scanning stopped")
    
    disable_bt.config(state=tk.DISABLED)
    realtime_bt.config(state=tk.NORMAL)

# Save output to file
def save_output():
    content = output.get(1.0, tk.END)
    if not content.strip(): messagebox.showwarning("Empty", "No output to save!"); return
    log_dir = os.path.dirname(os.path.abspath(__file__))
    filename = f"antivirus_log_{time.strftime('%Y%m%d_%H%M%S')}.txt"
    filepath = os.path.join(log_dir, filename)
    try:
        with open(filepath, "w") as f: f.write(content)
        messagebox.showinfo("✓ Saved", f"Log saved:\n{filepath}")
        output.insert(tk.END, f"[💾] Log saved: {filepath}\n")
    except Exception as e: messagebox.showerror("Error", f"Failed to save log:\n{str(e)}")

# Clear output display
def clear_output():
    if messagebox.askyesno("Clear", "Clear all output?"): output.delete(1.0, tk.END); output.insert(tk.END, "[🗑️] Output cleared\n")

def restore_quarantine():
    """Show quarantined files and allow user to restore them"""
    qdir = ensure_quarantine_dir()
    quarantined_files = os.listdir(qdir) if os.path.exists(qdir) else []
    
    if not quarantined_files:
        messagebox.showinfo("Quarantine", "No files in quarantine!")
        return
    
    output.delete(1.0, tk.END)
    output.insert(tk.END, "\n" + "="*70 + "\n")
    output.insert(tk.END, "[📋] QUARANTINED FILES\n")
    output.insert(tk.END, "="*70 + "\n\n")
    
    for i, file in enumerate(quarantined_files, 1):
        qpath = os.path.join(qdir, file)
        size = os.path.getsize(qpath) if os.path.exists(qpath) else 0
        size_kb = size / 1024
        output.insert(tk.END, f"[{i}] {file}\n    Size: {size_kb:.2f} KB\n    Path: {qpath}\n\n")
    
    app.update()
    
    # Ask which file to restore
    selected = simpledialog.askstring(
        "Restore File", 
        f"Enter file number (1-{len(quarantined_files)}) to restore,\nor original path to restore to.\n\n(Example: 1 or C:\\Users\\YourName\\Desktop\\file.txt)"
    )
    
    if not selected:
        return
    
    # Parse selection
    try:
        if selected.isdigit():
            idx = int(selected) - 1
            if 0 <= idx < len(quarantined_files):
                quarantined_file = quarantined_files[idx]
                # Extract original path from filename (format: timestamp_originalname)
                parts = quarantined_file.split('_', 4)
                if len(parts) >= 5:
                    original_name = '_'.join(parts[4:])
                    # Ask where to restore
                    restore_path = filedialog.asksaveasfilename(
                        initialfile=original_name,
                        title="Select where to restore the file"
                    )
                    if restore_path:
                        quarantined_path = os.path.join(qdir, quarantined_file)
                        if restore_from_quarantine(quarantined_path, restore_path):
                            output.insert(tk.END, f"[✓ RESTORED] {quarantined_file}\n    → {restore_path}\n")
                            messagebox.showinfo("✓ Success", f"File restored to:\n{restore_path}")
                        else:
                            output.insert(tk.END, f"[❌ FAILED] Could not restore {quarantined_file}\n")
                            messagebox.showerror("Error", "Failed to restore file!")
                else:
                    messagebox.showerror("Error", "Invalid quarantined file format!")
        else:
            messagebox.showerror("Error", "Invalid selection!")
    except Exception as e:
        messagebox.showerror("Error", f"Error: {str(e)}")
    
    output.insert(tk.END, "="*70 + "\n")

# Manual scan with action selection
def manual_scan():
    output.delete(1.0, tk.END); output.insert(tk.END, "[⏳] Select folder...\n")
    path = filedialog.askdirectory(title="Select Folder to Scan")
    if not path: return
    output.insert(tk.END, f"\n{'='*70}\n[🔍 SCAN STARTED] {path}\n{'='*70}\n")
    output.insert(tk.END, f"[⏰] Time: {time.strftime('%Y-%m-%d %H:%M:%S')}\n"); app.update()
    infected = scan_directory(path)
    output.insert(tk.END, f"[📊] Scan Complete | Files Checked: [Analyzing...]\n")
    if not infected: output.insert(tk.END, "[✅] Status: SAFE - No threats detected\n\n"); messagebox.showinfo("✅ Safe", "System clean!"); return
    output.insert(tk.END, f"[🚨] ALERT: {len(infected)} threat(s) found!\n\n")
    [output.insert(tk.END, f"[⚠️ THREAT] {os.path.basename(i)}\n    └─ Path: {i}\n") for i in infected]
    action = messagebox.askyesnocancel("🚨 Threats!", f"Found {len(infected)} threat(s)\n\nQuarantine (Yes) | Delete (No) | Cancel")
    if action is None: output.insert(tk.END, "[⏸️] Action Cancelled\n"); return
    action_fn, action_name = (quarantine_file, "QUARANTINED") if action else (delete_file, "DELETED")
    [output.insert(tk.END, f"[✓ {action_name}] {os.path.basename(f)}\n" if action_fn(f) else f"[❌ FAILED] {f}\n") for f in infected]
    output.insert(tk.END, f"\n[✓] Operation Complete: All {action_name.lower()}!\n{'='*70}\n")
    messagebox.showinfo("✓ Complete", f"All {action_name.lower()}!")

app = tk.Tk()
app.title("🛡️ Anti-Virus Shield")
app.geometry("800x620")
app.configure(bg="#1e1e1e")
tk.Label(app, text="🛡️ Anti-Virus Shield", font=("Arial", 20, "bold"), fg="#00FF00", bg="#1e1e1e").pack(pady=12)
tk.Label(app, text="Real-Time Threat Detection & Removal", font=("Arial", 10), fg="#888888", bg="#1e1e1e").pack(pady=2)

bf = tk.Frame(app, bg="#1e1e1e")
bf.pack(pady=8)
tk.Button(bf, text="🔍 Manual Scan", width=14, command=manual_scan, bg="#4CAF50", fg="white", font=("Arial", 9, "bold"), padx=4, pady=5, cursor="hand2").pack(side=tk.LEFT, padx=2)
realtime_bt = tk.Button(bf, text="⚡ Start Real-Time", width=14, command=start_realtime, bg="#2196F3", fg="white", font=("Arial", 9, "bold"), padx=4, pady=5, cursor="hand2")
realtime_bt.pack(side=tk.LEFT, padx=2)
disable_bt = tk.Button(bf, text="⏹️ Stop Scanning", width=12, command=stop_realtime, bg="#F44336", fg="white", font=("Arial", 9, "bold"), padx=4, pady=5, cursor="hand2", state=tk.DISABLED)
disable_bt.pack(side=tk.LEFT, padx=2)
tk.Button(bf, text="📋 Quarantine", width=12, command=restore_quarantine, bg="#9C27B0", fg="white", font=("Arial", 9, "bold"), padx=4, pady=5, cursor="hand2").pack(side=tk.LEFT, padx=2)
tk.Button(bf, text="💾 Save Log", width=10, command=save_output, bg="#FF9800", fg="white", font=("Arial", 9, "bold"), padx=4, pady=5, cursor="hand2").pack(side=tk.LEFT, padx=2)
tk.Button(bf, text="🗑️ Clear", width=8, command=clear_output, bg="#607D8B", fg="white", font=("Arial", 9, "bold"), padx=4, pady=5, cursor="hand2").pack(side=tk.LEFT, padx=2)

output = scrolledtext.ScrolledText(app, width=95, height=26, bg="#222222", fg="#00FF00", font=("Courier", 8), insertbackground="#00FF00")
output.pack(padx=10, pady=8, fill=tk.BOTH, expand=True)
output.insert(tk.END, "[✓] Anti-Virus Ready\n[*] Click 'Start Real-Time' to begin continuous monitoring\n")
app.mainloop()
