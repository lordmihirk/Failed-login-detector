from pathlib import Path
import tkinter as tk
from tkinter import filedialog, messagebox, ttk

from detector import DEFAULT_LOG_PATH, THRESHOLD, analyze_log, export_csv


class FailedLoginApp:
    """Plain native desktop UI for scanning SSH auth logs and exporting CSV alerts."""

    def __init__(self, root):
        self.root = root
        self.root.title("SSH Failed-Login Detector")
        self.root.geometry("820x420")
        self.root.minsize(680, 320)

        self.log_path_var = tk.StringVar(value=str(DEFAULT_LOG_PATH))
        self.threshold_var = tk.StringVar(value=str(THRESHOLD))
        self.status_var = tk.StringVar(value="Select an auth.log file and click Scan Log.")
        self.flagged = []

        self._build_ui()
        if Path(self.log_path_var.get()).is_file():
            self.scan_log()

    def _build_ui(self):
        controls = ttk.Frame(self.root, padding=10)
        controls.pack(fill="x")

        ttk.Label(controls, text="Log file:").grid(row=0, column=0, sticky="w", padx=(0, 6))
        ttk.Entry(controls, textvariable=self.log_path_var).grid(row=0, column=1, sticky="ew")
        ttk.Button(controls, text="Browse...", command=self.browse_log).grid(row=0, column=2, padx=(6, 12))

        ttk.Label(controls, text="Threshold:").grid(row=0, column=3, sticky="w", padx=(0, 6))
        ttk.Spinbox(controls, from_=1, to=1000, width=5, textvariable=self.threshold_var).grid(
            row=0, column=4, padx=(0, 12)
        )

        ttk.Button(controls, text="Scan Log", command=self.scan_log).grid(row=0, column=5, padx=(0, 6))
        ttk.Button(controls, text="Export CSV", command=self.save_csv).grid(row=0, column=6)
        controls.columnconfigure(1, weight=1)

        table_frame = ttk.Frame(self.root, padding=(10, 0, 10, 10))
        table_frame.pack(fill="both", expand=True)

        columns = ("ip", "count", "users", "first_attempt", "last_attempt")
        self.tree = ttk.Treeview(table_frame, columns=columns, show="headings")
        headings = {
            "ip": ("IP Address", 130),
            "count": ("Failed Attempts", 105),
            "users": ("Targeted Users", 250),
            "first_attempt": ("First Attempt", 130),
            "last_attempt": ("Last Attempt", 130),
        }
        for col, (label, width) in headings.items():
            self.tree.heading(col, text=label)
            anchor = "center" if col == "count" else "w"
            self.tree.column(col, width=width, anchor=anchor)

        scrollbar = ttk.Scrollbar(table_frame, orient="vertical", command=self.tree.yview)
        self.tree.configure(yscrollcommand=scrollbar.set)
        self.tree.pack(side="left", fill="both", expand=True)
        scrollbar.pack(side="right", fill="y")

        status_bar = ttk.Label(self.root, textvariable=self.status_var, relief="sunken", anchor="w", padding=(10, 4))
        status_bar.pack(fill="x", side="bottom")

    def browse_log(self):
        selected = filedialog.askopenfilename(
            title="Select SSH Auth Log",
            filetypes=[("Log files", "*.log *.txt"), ("All files", "*.*")],
        )
        if selected:
            self.log_path_var.set(selected)
            self.scan_log()

    def scan_log(self):
        log_path = Path(self.log_path_var.get().strip())
        if not log_path.is_file():
            messagebox.showerror("File Not Found", f"Could not find log file:\n{log_path}")
            return

        try:
            threshold = int(self.threshold_var.get().strip())
            if threshold < 1:
                raise ValueError
        except ValueError:
            messagebox.showerror("Invalid Threshold", "Threshold must be a positive integer.")
            return

        flagged, total_matches = analyze_log(log_path, threshold)
        self.flagged = flagged

        for row_id in self.tree.get_children():
            self.tree.delete(row_id)

        for item in flagged:
            self.tree.insert(
                "",
                "end",
                values=(
                    item["ip"],
                    item["count"],
                    ", ".join(item["users"]),
                    item["first_attempt"],
                    item["last_attempt"],
                ),
            )

        self.status_var.set(
            f"Scanned {total_matches} failed attempt(s) | Flagged {len(flagged)} IP(s) >= {threshold}"
        )

    def save_csv(self):
        if not self.flagged:
            messagebox.showinfo("Nothing to Export", "No flagged IPs to export. Scan a log first.")
            return

        save_path = filedialog.asksaveasfilename(
            title="Save CSV Report",
            defaultextension=".csv",
            initialfile="failed_login_report.csv",
            filetypes=[("CSV files", "*.csv"), ("All files", "*.*")],
        )
        if not save_path:
            return

        export_csv(self.flagged, save_path)
        self.status_var.set(f"Exported {len(self.flagged)} flagged IP(s) to {save_path}")


def main():
    root = tk.Tk()
    FailedLoginApp(root)
    root.mainloop()


if __name__ == "__main__":
    main()
