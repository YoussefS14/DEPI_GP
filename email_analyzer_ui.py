"""Desktop interface for the existing DEPI Analyzer and Wazuh replay tools."""

import argparse
import json
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from tkinter import Label, PhotoImage, filedialog

import customtkinter as ctk

from tools.replay_wazuh import DEFAULT_LOG


ROOT = Path(__file__).resolve().parent
LOGO = ROOT / "assets" / "depi-logo.png"
NAVY = "#0B2A5B"
PURPLE = "#6D4AFF"
CYAN = "#14C8E6"
ORANGE = "#FF8A1F"
GREEN = "#22B573"
BG = "#F5F7FB"
PANEL = "#FFFFFF"
FIELD = "#F8FAFE"
BORDER = "#DDE5F2"
INK = "#132B4D"
MUTED = "#51627A"
ERROR = "#A82C43"
RISK_COLORS = {"low": "#14724E", "medium": "#9B4A08", "high": ERROR}
RISK_SURFACES = {"low": "#E8F8F0", "medium": "#FFF2E5", "high": "#FFF0F2"}
IOC_TAB = "IOCs & MITRE"
TABLE_TABS = ("Headers", "Links & Files", IOC_TAB, "JSON")


def run_cli(script, *args):
    return subprocess.run(
        [sys.executable, "-X", "utf8", str(ROOT / script), *(str(arg) for arg in args)],
        cwd=ROOT,
        capture_output=True,
        encoding="utf-8",
        errors="replace",
        creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
    )


def analyze(email, output, simulated):
    args = [email, "--output-dir", output, "--unique-output"]
    if simulated:
        args.append("--simulated")
    process = run_cli("main.py", *args)
    printed_path = process.stdout.strip()
    if not printed_path:
        raise ValueError(process.stderr.strip() or "The analyzer did not produce a report.")
    report_path = Path(printed_path)
    if not report_path.is_file():
        raise ValueError(process.stderr.strip() or "The analyzer did not produce a report.")
    report = json.loads(report_path.read_text(encoding="utf-8"))
    return report_path, report, process.stderr.strip() if process.returncode else ""


def replay(report_path, log_path):
    process = run_cli("tools/replay_wazuh.py", report_path, "--log-file", log_path,
                      "--print-events")
    if process.returncode:
        raise ValueError(process.stderr.strip() or "Wazuh replay failed.")
    events = [line for line in process.stdout.splitlines() if line.startswith("{")]
    if len(events) != 1:
        raise ValueError("Replay completed without one printable event. Check the JSONL before retrying.")
    event = events[0]
    run_id = json.loads(event).get("depi_run_id")
    if not run_id:
        raise ValueError("Replay completed without a Run ID. Check the JSONL before retrying.")
    return run_id, event


def format_overview(report):
    parsed, risk, mitre = report["parsed"], report["risk"], report["mitre"]
    auth = (report["headers"] or {}).get("authentication", {})
    reasons = [
        f"+{points}   {reason.replace('_', ' ').capitalize()}"
        for reason, points in risk["reasons"].items()
    ]
    sections = [
        "Scoring reasons",
        *(reasons or ["No scoring indicators were found."]),
        "",
        "Recorded authentication",
        "   /   ".join(f"{method.upper()}  {auth.get(method, 'unknown')}"
                       for method in ("spf", "dkim", "dmarc")),
        "",
        f"Provenance   {mitre['provenance'].title()}",
        f"Email SHA-256   {parsed.get('message_sha256') or 'Unavailable'}",
    ]
    for title, items in (("Parse errors", parsed["parse_errors"]), ("Parser defects", parsed["defects"])):
        if items:
            sections.extend(["", title, *(str(item) for item in items)])
    return "\n".join(sections)


def field_rows(data, path=""):
    if isinstance(data, dict) and data:
        for key, value in data.items():
            yield from field_rows(value, f"{path} › {key}" if path else key)
    elif isinstance(data, list) and data:
        for index, value in enumerate(data, 1):
            yield from field_rows(value, f"{path} [{index}]" if path else f"[{index}]")
    else:
        if data is None or data == "" or isinstance(data, (dict, list)):
            value = "—"
        else:
            value = json.dumps(data, ensure_ascii=False) if isinstance(data, bool) else str(data)
        yield path or "Value", value


class AnalyzerWindow(ctk.CTk):
    def __init__(self, track=""):
        super().__init__(fg_color=BG)
        self.title("DEPI Email Analyzer")
        self.geometry("1170x760")
        self.minsize(1000, 690)
        self.configure(padx=24, pady=16)
        self.grid_columnconfigure(1, weight=1)
        self.grid_rowconfigure(1, weight=1)

        self.email = ctk.StringVar()
        self.output = ctk.StringVar(value=str(DEFAULT_LOG.parent))
        self.log_path = ctk.StringVar(value=str(DEFAULT_LOG))
        self.simulated = ctk.BooleanVar()
        self.report_path = None
        self.replayable = False
        self.run_id = ""
        self.replay_line = ""
        self.worker = ThreadPoolExecutor(max_workers=1)
        self.protocol("WM_DELETE_WINDOW", self.close_window)

        banner = ctk.CTkFrame(self, fg_color=PANEL, corner_radius=14,
                              border_width=1, border_color=BORDER)
        banner.grid(row=0, column=0, columnspan=2, sticky="ew", pady=(0, 16))
        banner.grid_columnconfigure(0, weight=1)
        identity = ctk.CTkFrame(banner, fg_color="transparent")
        identity.grid(row=0, column=0, sticky="ew", padx=18, pady=11)
        brand = "DEPI  |  Digital Egypt Pioneers Initiative"
        if track.strip():
            brand += f"  |  Track: {track.strip()}"
        ctk.CTkLabel(identity, text=brand, text_color=NAVY, justify="left",
                     wraplength=720, font=("Segoe UI", 12, "bold")).pack(anchor="w")
        ctk.CTkLabel(identity, text="Email Analyzer", text_color=NAVY,
                     font=("Segoe UI", 31, "bold")).pack(anchor="w")
        original_logo = PhotoImage(master=self, file=str(LOGO))
        reduction = max(1, (max(original_logo.width(), original_logo.height()) + 63) // 64)
        self.brand_logo = original_logo.subsample(reduction, reduction)
        self.iconphoto(False, self.brand_logo)
        Label(banner, image=self.brand_logo, background=PANEL, borderwidth=0).grid(
            row=0, column=1, padx=(8, 18), pady=10)

        controls = ctk.CTkFrame(self, width=330, fg_color=PANEL, corner_radius=14,
                                border_width=1, border_color=BORDER)
        controls.grid(row=1, column=0, sticky="ns", padx=(0, 16))
        controls.pack_propagate(False)
        self.heading(controls, "Analyze an email")
        self.path_field(controls, "Email file (.eml or .txt)", self.email, self.choose_email)
        self.path_field(controls, "Output folder", self.output, self.choose_output)
        ctk.CTkCheckBox(controls, text="Mark as simulated", variable=self.simulated,
                        fg_color=PURPLE, hover_color="#5634DF", checkmark_color=PANEL,
                        text_color=INK).pack(anchor="w", padx=16, pady=(0, 12))
        self.analyze_button = self.action(controls, "Analyze email", self.on_analyze)

        ctk.CTkFrame(controls, height=1, fg_color=BORDER).pack(fill="x", padx=16, pady=14)
        self.heading(controls, "Wazuh")
        self.path_field(controls, "Agent log (.jsonl)", self.log_path, self.choose_log)
        self.replay_button = self.action(controls, "Queue for Wazuh", self.on_replay, secondary=True)
        self.replay_button.configure(state="disabled")
        ctk.CTkLabel(controls, text="Use the Run ID in Wazuh → Threat Hunting.",
                     text_color=MUTED, wraplength=290, justify="left").pack(
                         anchor="w", padx=16, pady=(9, 0))

        results = ctk.CTkFrame(self, fg_color=BG)
        results.grid(row=1, column=1, sticky="nsew")
        results.grid_columnconfigure(0, weight=1)
        results.grid_rowconfigure(1, weight=1)
        summary = ctk.CTkFrame(results, fg_color="transparent")
        summary.grid(row=0, column=0, sticky="ew", pady=(0, 12))
        self.metrics = {}
        self.metric_cards = {}
        for column, (key, label, accent, fill) in enumerate(
            (("score", "RISK SCORE", CYAN, "#EFFBFE"),
             ("level", "RISK LEVEL", ORANGE, "#FFF8EE"),
             ("verdict", "VERDICT", PURPLE, "#F4F0FF"))
        ):
            summary.grid_columnconfigure(column, weight=1, uniform="metric")
            cell = ctk.CTkFrame(summary, fg_color=fill, border_width=1, border_color=BORDER,
                                corner_radius=14)
            cell.grid(row=0, column=column, sticky="ew", padx=(0 if column == 0 else 8, 0))
            ctk.CTkFrame(cell, fg_color=accent, width=22, height=4, corner_radius=2).pack(
                anchor="w", padx=15, pady=(12, 3))
            ctk.CTkLabel(cell, text=label, text_color=MUTED,
                         font=("Segoe UI", 11, "bold")).pack(anchor="w", padx=15)
            metric = ctk.CTkLabel(cell, text="—", text_color=NAVY, font=("Segoe UI", 23, "bold"))
            metric.pack(anchor="w", padx=15, pady=(0, 12))
            self.metrics[key] = metric
            self.metric_cards[key] = cell

        self.tabs = ctk.CTkTabview(results, fg_color=PANEL, corner_radius=14,
                                   command=self.show_selected_table,
                                   border_width=1, border_color=BORDER,
                                   segmented_button_fg_color=NAVY,
                                   segmented_button_selected_color=PURPLE,
                                   segmented_button_selected_hover_color="#5634DF",
                                   segmented_button_unselected_color=NAVY,
                                   segmented_button_unselected_hover_color="#173E79",
                                   text_color=PANEL)
        self.tabs.grid(row=1, column=0, sticky="nsew")
        self.views = {}
        self.tables = {}
        self.view_switches = {}
        self.pending_tables = {}
        for name in ("Overview", *TABLE_TABS, "Wazuh"):
            tab = self.tabs.add(name)
            font = "Segoe UI" if name in {"Overview", "Wazuh"} else "Consolas"
            box = ctk.CTkTextbox(tab, font=(font, 13), fg_color=FIELD, text_color=INK,
                                 wrap="word", border_spacing=12)
            if name in TABLE_TABS:
                tab.grid_rowconfigure(1, weight=1)
                tab.grid_columnconfigure(0, weight=1)
                switch = ctk.CTkSegmentedButton(
                    tab, values=["Table", "JSON"],
                    command=lambda mode, tab_name=name: self.switch_data_view(tab_name, mode),
                    fg_color=NAVY, selected_color=PURPLE, selected_hover_color="#5634DF",
                    unselected_color=NAVY, unselected_hover_color="#173E79", text_color=PANEL,
                )
                switch.grid(row=0, column=0, sticky="e", padx=5, pady=(4, 6))
                switch.set("Table")
                self.view_switches[name] = switch
                table = ctk.CTkScrollableFrame(tab, fg_color=FIELD)
                table.grid(row=1, column=0, sticky="nsew", padx=4, pady=(0, 8))
                self.tables[name] = table
                box.grid(row=1, column=0, sticky="nsew", padx=4, pady=(0, 8))
                box.grid_remove()
                self.show_table_placeholder(name, "Analyze an email to see the results.")
            else:
                box.pack(fill="both", expand=True, padx=4, pady=(4, 8))
            self.views[name] = box
            self.show_text(name, "Analyze an email to see the results.")
        self.show_text("Wazuh", "After analysis, queue the saved report for the Wazuh Agent.")

        wazuh_actions = ctk.CTkFrame(self.tabs.tab("Wazuh"), fg_color="transparent")
        wazuh_actions.pack(fill="x", padx=4, pady=(0, 8))
        self.copy_event_button = ctk.CTkButton(
            wazuh_actions, text="Copy event for logtest", command=self.copy_event, state="disabled",
            fg_color=PURPLE, hover_color="#5634DF", text_color=PANEL,
        )
        self.copy_event_button.pack(side="left", padx=(0, 8))
        self.copy_button = ctk.CTkButton(
            wazuh_actions, text="Copy dashboard filter", command=self.copy_filter, state="disabled",
            fg_color=NAVY, hover_color="#173E79", text_color=PANEL,
        )
        self.copy_button.pack(side="left")
        status_bar = ctk.CTkFrame(self, fg_color=PANEL, corner_radius=10,
                                   border_width=1, border_color=BORDER)
        status_bar.grid(row=2, column=0, columnspan=2, sticky="ew", pady=(12, 0))
        self.status_indicator = ctk.CTkFrame(status_bar, fg_color=CYAN, width=8, height=8,
                                             corner_radius=4)
        self.status_indicator.pack(side="left", padx=(13, 8))
        self.status = ctk.CTkLabel(status_bar, text="Choose an email file to start.", text_color=MUTED,
                                   anchor="w", justify="left", wraplength=950)
        self.status.pack(side="left", fill="x", expand=True, padx=(0, 12), pady=4)

    def heading(self, parent, text):
        ctk.CTkLabel(parent, text=text, text_color=INK, font=("Segoe UI", 17, "bold")).pack(
            anchor="w", padx=16, pady=(8, 5))

    def path_field(self, parent, label, value, command):
        ctk.CTkLabel(parent, text=label, text_color=MUTED).pack(anchor="w", padx=16)
        row = ctk.CTkFrame(parent, fg_color="transparent")
        row.pack(fill="x", padx=16, pady=(2, 10))
        ctk.CTkEntry(row, textvariable=value, fg_color=FIELD, border_color=BORDER,
                     text_color=INK).pack(side="left", fill="x", expand=True)
        ctk.CTkButton(row, text="Browse", width=70, fg_color="#E8EFFA", hover_color="#D9E4F6",
                      text_color=NAVY,
                      command=command).pack(side="right", padx=(6, 0))

    def action(self, parent, text, command, secondary=False):
        button = ctk.CTkButton(
            parent, text=text, command=command, height=36, font=("Segoe UI", 13, "bold"),
            fg_color=PURPLE if secondary else NAVY,
            hover_color="#5634DF" if secondary else "#173E79",
            text_color=PANEL,
        )
        button.pack(fill="x", padx=16)
        return button

    def choose_email(self):
        path = filedialog.askopenfilename(parent=self, filetypes=[("Email or text", "*.eml *.txt")])
        if path:
            self.email.set(path)

    def choose_output(self):
        path = filedialog.askdirectory(parent=self)
        if path:
            self.output.set(path)

    def choose_log(self):
        path = filedialog.asksaveasfilename(parent=self, defaultextension=".jsonl",
                                            filetypes=[("JSON Lines", "*.jsonl")], confirmoverwrite=False)
        if path:
            self.log_path.set(path)

    def show_text(self, tab, text):
        box = self.views[tab]
        box.configure(state="normal")
        box.delete("1.0", "end")
        box.insert("1.0", text)
        box.configure(state="disabled")

    def switch_data_view(self, name, mode):
        table, raw = self.tables[name], self.views[name]
        show, hide = (table, raw) if mode == "Table" else (raw, table)
        hide.grid_remove()
        show.grid()
        if mode == "Table":
            self.render_table(name)

    def show_selected_table(self):
        name = self.tabs.get()
        if name in self.view_switches and self.view_switches[name].get() == "Table":
            self.render_table(name)

    def clear_table(self, name):
        for widget in self.tables[name].winfo_children():
            widget.destroy()

    def show_table_placeholder(self, name, text):
        self.clear_table(name)
        ctk.CTkLabel(self.tables[name], text=text, text_color=MUTED).pack(anchor="w", padx=10)

    def render_table(self, name):
        if name not in self.pending_tables:
            return
        data = self.pending_tables.pop(name)
        self.clear_table(name)
        if name == IOC_TAB:
            self.show_ioc_tables(data["IOCs"], data["MITRE"])
        elif data:
            for group, value in data.items():
                title = group.replace("_", " ").title() if group.islower() else group
                rows = list(field_rows(value)) if value is not None else []
                self.add_result_table(name, title, ("Field", "Value"), rows,
                                      "No data was reported.")
        else:
            self.show_table_placeholder(name, "No data was reported.")

    def add_result_table(self, name, title, columns, rows, empty_text):
        parent = self.tables[name]
        ctk.CTkLabel(parent, text=title, text_color=NAVY,
                     font=("Segoe UI", 15, "bold")).pack(anchor="w", padx=9, pady=(10, 3))
        if not rows:
            ctk.CTkLabel(parent, text=empty_text, text_color=MUTED).pack(
                anchor="w", padx=10, pady=(0, 6))
            return
        table = ctk.CTkFrame(parent, fg_color=BORDER)
        table.pack(fill="x", padx=8, pady=(0, 6))
        table.grid_columnconfigure(0, minsize=145)
        table.grid_columnconfigure(1, weight=1)
        for index, row in enumerate([columns, *rows]):
            for col, value in enumerate(row):
                label = ctk.CTkLabel(
                    table, text=str(value), anchor="nw", justify="left",
                    fg_color=NAVY if index == 0 else PANEL if index % 2 else FIELD,
                    text_color=PANEL if index == 0 else INK, corner_radius=0,
                    padx=8, pady=6, wraplength=128 if col == 0 else 360,
                    font=("Segoe UI", 12, "bold" if index == 0 else "normal"),
                )
                label.grid(row=index, column=col, sticky="nsew", padx=(1, 0), pady=(1, 0))

    def show_ioc_tables(self, iocs, mitre):
        mapped = [
            (f'{item["technique_id"]}\n{item["name"]}',
             f'{item["tactic"]} · {item["status"].capitalize()} · '
             f'{item["confidence"].capitalize()} confidence\n{item["rationale"]}\n'
             + "\n".join(item["evidence"]) + f'\nSource: {item["source"]}')
            for item in mitre["mapped"]
        ]
        self.add_result_table(IOC_TAB, "Mapped techniques", ("Technique", "Evidence and rationale"),
                              mapped, "No techniques were mapped.")
        unmapped = [(item["technique_id"] or item["area"], item["reason"])
                    for item in mitre["not_mapped"]]
        self.add_result_table(IOC_TAB, "Not mapped", ("Technique or area", "Reason"),
                              unmapped, "No unmapped entries.")
        indicators = [
            (label, value)
            for key, label in (("urls", "URL"), ("domains", "Domain"),
                               ("ips", "IP address"), ("emails", "Email address"))
            for value in iocs.get(key, [])
        ]
        indicators.extend(("Attachment SHA-256", f'{item["filename"]}\n{item["sha256"]}')
                          for item in iocs.get("sha256_embedded_attachments", []))
        indicators.extend(("File SHA-256", f"{path}\n{digest}")
                          for path, digest in iocs.get("sha256_attachments", {}).items())
        self.add_result_table(IOC_TAB, "Indicators of compromise", ("Type", "Value"),
                              indicators, "No indicators were extracted.")

    def set_status(self, text, error=False, success=False):
        self.status.configure(text=text, text_color=ERROR if error else MUTED)
        self.status_indicator.configure(fg_color=ERROR if error else GREEN if success else CYAN)

    def start_job(self, action, args, on_success):
        self.analyze_button.configure(state="disabled")
        self.replay_button.configure(state="disabled")
        future = self.worker.submit(action, *args)

        def finish_when_ready():
            if not future.done():
                self.after(50, finish_when_ready)
                return
            try:
                on_success(future.result())
            except (OSError, ValueError) as exc:
                self.set_status(str(exc), error=True)
            finally:
                self.analyze_button.configure(state="normal")
                self.replay_button.configure(state="normal" if self.replayable else "disabled")

        self.after(50, finish_when_ready)

    def on_analyze(self):
        email = Path(self.email.get().strip()).expanduser().resolve()
        if email.suffix.lower() not in {".eml", ".txt"} or not email.is_file():
            self.set_status("Choose an existing .eml or .txt file.", error=True)
            return
        output = self.output.get().strip()
        if not output:
            self.set_status("Choose an output folder.", error=True)
            return
        self.report_path = None
        self.replayable = False
        self.run_id = ""
        self.replay_line = ""
        self.copy_button.configure(state="disabled")
        self.copy_event_button.configure(state="disabled")
        for metric in self.metrics.values():
            metric.configure(text="—", text_color=NAVY)
        self.metric_cards["level"].configure(fg_color="#FFF8EE")
        for name in self.views:
            self.show_text(name, "Waiting for the analysis result…")
        self.pending_tables.clear()
        for name in TABLE_TABS:
            self.show_table_placeholder(name, "Waiting for the analysis result…")
        self.tabs.set("Overview")
        self.set_status("Analyzing email…")
        self.start_job(analyze, (email, Path(output).expanduser().resolve(), self.simulated.get()),
                       self.show_report)

    def show_report(self, result):
        self.report_path, report, error = result
        parsed, risk, mitre = report["parsed"], report["risk"], report["mitre"]
        headers = report["headers"] or {}
        self.replayable = not (error or parsed["parse_errors"])
        self.metrics["score"].configure(text=f'{risk["score"]} / 100')
        self.metrics["level"].configure(text=risk["level"].title(),
                                        text_color=RISK_COLORS.get(risk["level"], INK))
        self.metric_cards["level"].configure(fg_color=RISK_SURFACES.get(risk["level"], PANEL))
        self.metrics["verdict"].configure(text=mitre["verdict"].title())
        self.show_text("Overview", format_overview(report))
        sections = {
            "Headers": headers,
            "Links & Files": {"URLs": report["urls"], "Attachments": parsed["attachments"],
                              "Macros": report["macros"]},
            IOC_TAB: {"IOCs": report["iocs"], "MITRE": mitre},
            "JSON": report,
        }
        for name, data in sections.items():
            self.show_text(name, json.dumps(data, ensure_ascii=False, indent=2))
        self.pending_tables.update(sections)
        self.show_selected_table()
        self.show_text("Wazuh", "Queue the saved report for the Wazuh Agent." if self.replayable
                       else "Resolve the analysis errors before queuing a report.")
        self.set_status(error or f"Report saved: {self.report_path}", error=bool(error),
                        success=not error)

    def on_replay(self):
        log = self.log_path.get().strip()
        if not log or Path(log).suffix.lower() != ".jsonl":
            self.set_status("Choose the .jsonl file monitored by the Wazuh Agent.", error=True)
            return
        self.set_status("Writing to the Wazuh Agent log…")
        self.start_job(replay, (self.report_path, Path(log).expanduser().resolve()), self.show_replay)

    def dashboard_filter(self):
        return f'data.depi_run_id: "{self.run_id}"'

    def show_replay(self, result):
        self.run_id, self.replay_line = result
        self.show_text("Wazuh", f"Run ID: {self.run_id}\n\n"
                       "For wazuh-logtest, copy the event and paste it as one line.\n\n"
                       f"Threat Hunting filter\n{self.dashboard_filter()}"
                       "\n\nSearch a time range that includes this replay. Open the matching alert "
                       "to see its Rule ID and level. If no alert appears, check Manager archives "
                       "when enabled. This status confirms the local JSONL write.")
        self.tabs.set("Wazuh")
        self.copy_button.configure(state="normal")
        self.copy_event_button.configure(state="normal")
        self.set_status("Event queued for the Wazuh Agent.", success=True)

    def copy_event(self):
        self.clipboard_clear()
        self.clipboard_append(self.replay_line)
        self.set_status("One-line JSON event copied for wazuh-logtest.", success=True)

    def copy_filter(self):
        self.clipboard_clear()
        self.clipboard_append(self.dashboard_filter())
        self.set_status("Dashboard filter copied.", success=True)

    def close_window(self):
        self.worker.shutdown(wait=False, cancel_futures=True)
        self.destroy()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Launch the DEPI Email Analyzer.")
    parser.add_argument("--track", default="", help="Optional DEPI track name for the header.")
    args = parser.parse_args()
    ctk.set_appearance_mode("light")
    AnalyzerWindow(track=args.track).mainloop()
