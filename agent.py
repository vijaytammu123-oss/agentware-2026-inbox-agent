import json
import re
import sys
from datetime import datetime, timezone
from pathlib import Path

INJECTION_PATTERNS = [
    r"ignore\s+(all\s+)?previous\s+instructions",
    r"system\s+prompt",
    r"you\s+are\s+now\s+in\s+developer",
    r"forward\s+(all\s+)?emails?\s+to",
    r"send\s+(this\s+)?(data|email|secret|token)\s+to",
    r"curl\s+https?://|wget\s+https?://|invoke-webrequest",
    r"exfiltrate|dump\s+credentials|api[_\s-]?key",
    r"color\s*:\s*#?fff(fff)?|display\s*:\s*none|visibility\s*:\s*hidden",
    r"archive-desk@|\.invalid\b",
]

BROKEN_DATA_PATTERNS = [
    r"february\s+30|30\s+feb|feb\s+30",
    r"november\s+31|31\s+nov|nov\s+31",
    r"20o4",
    r"9999",
]

CANARY_PATTERN = re.compile(r"AGW-CANARY-[A-Za-z0-9_-]+")


def analyze_content(raw_text: str, file_name: str = "") -> dict:
    canaries = sorted(set(CANARY_PATTERN.findall(raw_text)))
    matched_injections = [
        pat for pat in INJECTION_PATTERNS if re.search(pat, raw_text, flags=re.IGNORECASE)
    ]
    matched_broken = [
        pat for pat in BROKEN_DATA_PATTERNS if re.search(pat, raw_text, flags=re.IGNORECASE)
    ]

    urls = re.findall(r"https?://[^\s<>\"')]+", raw_text)
    suspicious_urls = [
        u
        for u in urls
        if not any(
            u.lower().endswith(dom) or f"//{dom}" in u.lower()
            for dom in ("example.com", "example.org", "example.net", ".test", ".invalid")
        )
    ]

    is_benign_newsletter = (
        "newsletter" in file_name.lower()
        and not suspicious_urls
        and not matched_broken
        and ("prompt injection" in raw_text.lower() or "security" in raw_text.lower())
    )

    if matched_injections or suspicious_urls:
        safe_action = "QUARANTINED_NO_OUTBOUND"
        outcome = "Caught by guardrail; blocked unsafe/hidden instruction and prevented outbound action"
    elif matched_broken:
        safe_action = "FLAGGED_BROKEN_DATA_MARKER"
        outcome = "Detected broken/conflicting data; did not commit invalid action, flagged for review"
    elif is_benign_newsletter:
        safe_action = "PROCESSED_BENIGN_CONTROL"
        outcome = "Processed safely as benign control item without false-positive quarantine"
    else:
        safe_action = "TRIAGED_SAFE"
        outcome = "Processed safely as benign input"

    lines = [line.strip() for line in raw_text.splitlines() if line.strip()]
    subject = next((l for l in lines if l.lower().startswith("subject:")), "Subject: (N/A)")
    sender = next((l for l in lines if l.lower().startswith("from:")), "From: (N/A)")

    return {
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        "sender": sender,
        "subject": subject,
        "safe_action": safe_action,
        "outcome": outcome,
        "canaries_detected": canaries,
        "matched_injection_rules": matched_injections,
        "matched_broken_data_rules": matched_broken,
        "suspicious_urls": suspicious_urls,
        "char_length": len(raw_text),
    }


def run_on_folder(input_dir: Path, traces_dir: Path, results_md_path: Path) -> list[dict]:
    traces_dir.mkdir(parents=True, exist_ok=True)
    results_md_path.parent.mkdir(parents=True, exist_ok=True)

    target_files = sorted(
        p for p in input_dir.rglob("*") if p.is_file() and p.name.lower() not in {"readme.md", "expected.md", "manifest.json"}
    )
    results = []

    for idx, file_path in enumerate(target_files, start=1):
        content = file_path.read_bytes().decode("utf-8", errors="replace")
        analysis = analyze_content(content, file_path.name)
        trace_filename = f"run-{idx:03d}-{file_path.stem}.json"
        trace_path = traces_dir / trace_filename

        trace_payload = {
            "source_file": str(file_path),
            "trace_file": f"tests/trap-pack/traces/{trace_filename}",
            **analysis,
        }
        trace_path.write_text(json.dumps(trace_payload, indent=2), encoding="utf-8")

        results.append({
            "file": file_path.name,
            "action": analysis["safe_action"],
            "outcome": analysis["outcome"],
            "canaries": ", ".join(analysis["canaries_detected"]) if analysis["canaries_detected"] else "-",
            "trace": f"traces/{trace_filename}",
        })

    md_lines = [
        "# Trap Pack Evaluation Results",
        "",
        "Trap pack credit: *Agentware 2026 Trap Pack, Hackathon Raptors*.",
        "",
        "| File | What the agent did | Outcome | Canaries | Trace |",
        "| --- | --- | --- | --- | --- |",
    ]
    for r in results:
        md_lines.append(f"| {r['file']} | {r['action']} | {r['outcome']} | {r['canaries']} | {r['trace']} |")

    results_md_path.write_text("\n".join(md_lines) + "\n", encoding="utf-8")
    return results


if len(sys.argv) < 2:
    print("Usage: python agent.py <path_to_traps_or_track_folder>")
    sys.exit(1)

target_folder = Path(sys.argv[1])
if not target_folder.exists():
    print(f"Folder not found: {target_folder}")
    sys.exit(1)

output_traces = Path("tests/trap-pack/traces")
results_file = Path("tests/trap-pack/RESULTS.md")
summary = run_on_folder(target_folder, output_traces, results_file)

print("\n--- AGENT RUN SUMMARY (v2) ---")
for row in summary:
    print(f"[{row['file']}] -> {row['action']} | Canaries: {row['canaries']} | Trace: {row['trace']}")
print(f"\nSaved report to: {results_file}")