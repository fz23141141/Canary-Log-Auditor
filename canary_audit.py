import argparse
import hashlib
import json
import platform
import re
import subprocess
from datetime import datetime, timezone
from pathlib import Path


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def collect_hashes(root: Path) -> dict[str, str]:
    snapshot: dict[str, str] = {}
    if not root.exists():
        return snapshot
    for p in sorted(root.rglob("*")):
        if p.is_file():
            rel = p.relative_to(root).as_posix()
            snapshot[rel] = sha256_file(p)
    return snapshot


def collect_log_events(log_path: Path | None, limit: int = 25) -> list[str]:
    patterns = re.compile(
        r"(Failed password|Accepted|sudo|session opened|UFW|SURICATA|error|authentication failure)",
        re.IGNORECASE,
    )
    events: list[str] = []

    if log_path and log_path.exists():
        lines = log_path.read_text(encoding="utf-8", errors="replace").splitlines()
        for line in reversed(lines):
            if patterns.search(line):
                events.append(line.strip())
                if len(events) >= limit:
                    break
        events.reverse()
        return events

    if platform.system().lower() == "linux":
        try:
            proc = subprocess.run(
                ["journalctl", "-n", "100", "--no-pager"],
                capture_output=True,
                text=True,
                timeout=5,
                check=False,
            )
            for line in proc.stdout.splitlines():
                if patterns.search(line):
                    events.append(line.strip())
            return events[-limit:]
        except (FileNotFoundError, subprocess.SubprocessError):
            pass

    return ["No Linux journalctl/auth log source available on this host; attach VM export in evidence/."]


def main() -> None:
    parser = argparse.ArgumentParser(description="Canary integrity & log timeline auditor")
    parser.add_argument("--target", required=True, help="Sandboxed folder to monitor")
    parser.add_argument("--baseline", default="baseline.json", help="Baseline JSON path")
    parser.add_argument("--manifest", default="run_manifest.json", help="Output manifest JSON")
    parser.add_argument("--logs", default="", help="Optional auth/syslog file path")
    args = parser.parse_args()

    target = Path(args.target)
    baseline_path = Path(args.baseline)
    current = collect_hashes(target)

    if not baseline_path.exists():
        baseline_path.write_text(json.dumps(current, indent=2), encoding="utf-8")
        print(f"[INIT] Saved baseline for {len(current)} files -> {baseline_path}")
        return

    baseline = json.loads(baseline_path.read_text(encoding="utf-8"))

    added = sorted(set(current) - set(baseline))
    removed = sorted(set(baseline) - set(current))
    modified = sorted(
        k for k in (set(current) & set(baseline)) if current[k] != baseline[k]
    )

    suspicious_burst = (len(modified) + len(removed)) >= 3
    log_file = Path(args.logs) if args.logs else None
    log_events = collect_log_events(log_file)

    manifest = {
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        "host": platform.node(),
        "os": platform.platform(),
        "target_dir": str(target),
        "baseline_file_count": len(baseline),
        "current_file_count": len(current),
        "diff": {
            "added": added,
            "removed": removed,
            "modified": modified,
            "suspicious_mass_change_alert": suspicious_burst,
        },
        "correlated_log_events": log_events,
    }

    Path(args.manifest).write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    print(
        f"[AUDIT] added={len(added)} modified={len(modified)} "
        f"removed={len(removed)} alert={suspicious_burst} -> {args.manifest}"
    )


if __name__ == "__main__":
    main()
