#!/usr/bin/env python3
"""
VexShield — One-scan AI App Access Auditor
Local-first scanner that reveals what AI apps on your machine can actually reach.
Camera, mic, files, background processes, network, suspicious activity.
"""

import argparse
import json
import platform
import sys
from datetime import datetime
from pathlib import Path

try:
    import psutil
    from rich.console import Console
    from rich.table import Table
    from rich.panel import Panel
except ImportError:
    print("Install dependencies: pip install -r requirements.txt")
    sys.exit(1)

console = Console()
SIGNATURES_PATH = Path(__file__).parent / "data" / "ai_signatures.json"

def load_signatures():
    if not SIGNATURES_PATH.exists():
        return {"processes": [], "keywords": [], "sensitive_access": {}}
    with open(SIGNATURES_PATH) as f:
        return json.load(f)

def is_ai_process(proc, sigs):
    try:
        name = proc.name().lower()
        cmdline = " ".join(proc.cmdline()).lower() if proc.cmdline() else ""
    except (psutil.NoSuchProcess, psutil.AccessDenied):
        return False, None

    for entry in sigs.get("processes", []):
        for alias in entry.get("aliases", []) + [entry["name"]]:
            if alias.lower() in name or alias.lower() in cmdline:
                return True, entry
    for kw in sigs.get("keywords", []):
        if kw in name or kw in cmdline:
            return True, {"name": name, "risk": "medium", "notes": f"Keyword match: {kw}"}
    return False, None

def get_open_files(proc):
    try:
        return [f.path for f in proc.open_files() if f.path]
    except (psutil.AccessDenied, psutil.NoSuchProcess):
        return []

def get_connections(proc):
    try:
        return [c for c in proc.connections(kind="inet") if c.raddr]
    except (psutil.AccessDenied, psutil.NoSuchProcess):
        return []

def check_sensitive_access(files, sigs):
    sensitive = {"camera": False, "mic": False, "files": []}
    sens = sigs.get("sensitive_access", {})
    for f in files:
        fl = f.lower()
        if any(k in fl for k in sens.get("camera", [])):
            sensitive["camera"] = True
        if any(k in fl for k in sens.get("mic", [])):
            sensitive["mic"] = True
        for pat in sens.get("files", []):
            if pat.lower() in fl:
                sensitive["files"].append(f)
    return sensitive

def scan_system():
    sigs = load_signatures()
    findings = []
    for proc in psutil.process_iter(["pid", "name", "username", "status"]):
        is_ai, meta = is_ai_process(proc, sigs)
        if not is_ai:
            continue
        try:
            files = get_open_files(proc)
            conns = get_connections(proc)
            sensitive = check_sensitive_access(files, sigs)
            findings.append({
                "pid": proc.pid,
                "name": proc.name(),
                "user": proc.username(),
                "status": proc.status(),
                "meta": meta,
                "open_files_count": len(files),
                "open_files_sample": files[:15],
                "connections": [{"remote": f"{c.raddr.ip}:{c.raddr.port}", "status": c.status} for c in conns[:10]],
                "sensitive": sensitive,
                "cmdline": " ".join(proc.cmdline())[:200] if proc.cmdline() else ""
            })
        except Exception:
            continue
    return findings

def generate_report(findings):
    ts = datetime.now().isoformat()
    return {
        "scan_time": ts,
        "platform": platform.platform(),
        "hostname": platform.node(),
        "total_ai_processes": len(findings),
        "findings": findings,
        "risk_summary": {
            "high": sum(1 for f in findings if f["meta"].get("risk") == "high"),
            "medium": sum(1 for f in findings if f["meta"].get("risk") == "medium"),
            "with_sensitive_files": sum(1 for f in findings if f["sensitive"]["files"]),
            "with_network": sum(1 for f in findings if f["connections"])
        }
    }

def print_report(report):
    console.print(Panel.fit("[bold cyan]VexShield Scan Report[/]", subtitle=report["scan_time"]))
    table = Table(title="AI Processes Detected")
    table.add_column("PID", style="dim")
    table.add_column("Name")
    table.add_column("Risk")
    table.add_column("Files")
    table.add_column("Net")
    table.add_column("Sensitive")
    for f in report["findings"]:
        sens = []
        if f["sensitive"]["camera"]: sens.append("CAM")
        if f["sensitive"]["mic"]: sens.append("MIC")
        if f["sensitive"]["files"]: sens.append(f"FILES({len(f['sensitive']['files'])})")
        table.add_row(
            str(f["pid"]),
            f["name"],
            f["meta"].get("risk", "unk"),
            str(f["open_files_count"]),
            str(len(f["connections"])),
            " ".join(sens) or "-"
        )
    console.print(table)
    console.print(f"\n[bold]Risk Summary:[/] High: {report['risk_summary']['high']} | "
                  f"Medium: {report['risk_summary']['medium']} | "
                  f"With sensitive files: {report['risk_summary']['with_sensitive_files']}")

def main():
    parser = argparse.ArgumentParser(description="VexShield — AI App Access Auditor")
    parser.add_argument("command", choices=["scan", "watch"], help="scan once or watch")
    parser.add_argument("--json", action="store_true", help="Output raw JSON")
    parser.add_argument("--save", type=str, help="Save report to file")
    args = parser.parse_args()

    if args.command == "scan":
        console.print("[bold green]Running VexShield one-scan...[/]")
        findings = scan_system()
        report = generate_report(findings)
        if args.json:
            print(json.dumps(report, indent=2))
        else:
            print_report(report)
        if args.save:
            with open(args.save, "w") as f:
                json.dump(report, f, indent=2)
            console.print(f"[green]Report saved to {args.save}[/]")
    elif args.command == "watch":
        console.print("[yellow]Watch mode — press Ctrl+C to stop[/]")
        try:
            while True:
                findings = scan_system()
                console.clear()
                print_report(generate_report(findings))
                import time; time.sleep(5)
        except KeyboardInterrupt:
            console.print("\n[red]Stopped[/]")

if __name__ == "__main__":
    main()
