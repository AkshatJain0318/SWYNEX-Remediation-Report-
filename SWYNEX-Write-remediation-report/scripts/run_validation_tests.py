#!/usr/bin/env python3
"""
Swynex Technologies - Security Analyst Internship (Curriculum V2 / Task 04)
Author: Akshat Jain (GitHub: AkshatJain0318)
Script: run_validation_tests.py
Purpose: Execute automated validation suite (T01-T04), log raw CLI output in
         evidence/validation-test-log.txt, and populate output/validation-results.csv.
"""

import csv
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
LOG_FILE = ROOT / "evidence" / "validation-test-log.txt"
RESULTS_CSV = ROOT / "output" / "validation-results.csv"


def run_case(cmd: list) -> tuple:
    proc = subprocess.run(cmd, cwd=str(ROOT), capture_output=True, text=True, check=False)
    combined = (proc.stdout or "") + (proc.stderr or "")
    return proc.returncode, combined.strip()


def main() -> int:
    log_lines = [
        "========================================================================",
        "SWYNEX SECURITY ANALYST INTERNSHIP - TASK 04 VALIDATION TEST LOG",
        "Intern / Author : Akshat Jain",
        f"Executed (UTC)  : {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M:%S UTC')}",
        "Scope           : Remediation report & retest evidence (synthetic lab only)",
        "========================================================================",
        "",
    ]

    cases = [
        {
            "test_id": "T01",
            "test_case": "Normal input (input/practice-data.csv + task03-defensive-findings.csv)",
            "cmd": [
                sys.executable,
                "scripts/generate_remediation_report.py",
                "--input", "input/practice-data.csv",
                "--findings", "input/task03-defensive-findings.csv",
                "--plan-output", "output/remediation-plan.csv",
                "--memo-output", "output/remediation-memo.md",
            ],
            "expected": (
                "Exit code 0; generates 5 prioritized remediation items (2 P1, 1 P2, 2 P3) "
                "reconciling 24/24 events and writes output/remediation-memo.md & output/remediation-plan.csv."
            ),
            "check": lambda rc, out: rc == 0
            and "5 prioritized remediation items (2 P1, 1 P2, 2 P3)" in out
            and "24/24 events" in out
            and (ROOT / "output/remediation-memo.md").exists()
            and (ROOT / "output/remediation-plan.csv").exists(),
        },
        {
            "test_id": "T02",
            "test_case": "Missing or empty input (tests/test-empty-input.csv, 0 data rows)",
            "cmd": [
                sys.executable,
                "scripts/generate_remediation_report.py",
                "--input", "tests/test-empty-input.csv",
                "--findings", "input/task03-defensive-findings.csv",
                "--plan-output", "evidence/tmp-t02-plan.csv",
                "--memo-output", "evidence/tmp-t02-memo.md",
            ],
            "expected": (
                "Exit code 1; rejects empty input with explicit error and writes no output files."
            ),
            "check": lambda rc, out: rc == 1
            and "0 data records" in out
            and not (ROOT / "evidence/tmp-t02-memo.md").exists(),
        },
        {
            "test_id": "T03",
            "test_case": "Constraint violation (tests/test-constraint-violation.csv: asset PROD-99 & invalid severity 'urgent')",
            "cmd": [
                sys.executable,
                "scripts/generate_remediation_report.py",
                "--input", "tests/test-constraint-violation.csv",
                "--findings", "input/task03-defensive-findings.csv",
                "--plan-output", "evidence/tmp-t03-plan.csv",
                "--memo-output", "evidence/tmp-t03-memo.md",
            ],
            "expected": (
                "Exit code 1; blocks out-of-scope asset 'PROD-99' and invalid severity 'urgent'."
            ),
            "check": lambda rc, out: rc == 1
            and "PROD-99" in out
            and "urgent" in out
            and not (ROOT / "evidence/tmp-t03-memo.md").exists(),
        },
        {
            "test_id": "T04",
            "test_case": "Missing field without silent fill (tests/test-missing-field.csv: blank service)",
            "cmd": [
                sys.executable,
                "scripts/generate_remediation_report.py",
                "--input", "tests/test-missing-field.csv",
                "--findings", "input/task03-defensive-findings.csv",
                "--plan-output", "evidence/tmp-t04-plan.csv",
                "--memo-output", "evidence/tmp-t04-memo.md",
            ],
            "expected": (
                "Exit code 1; flags blank required field 'service' without silently replacing it."
            ),
            "check": lambda rc, out: rc == 1
            and "Missing/empty value in required field 'service'" in out
            and not (ROOT / "evidence/tmp-t04-memo.md").exists(),
        },
    ]

    results = []
    all_passed = True
    for tc in cases:
        rc, out = run_case(tc["cmd"])
        passed = tc["check"](rc, out)
        if not passed:
            all_passed = False

        status = "PASS" if passed else "FAIL"
        observed = f"Exit code {rc}. Output: {out.replace(chr(10), ' | ')}"
        evidence_ref = f"evidence/validation-test-log.txt (Section {tc['test_id']}); input={tc['cmd'][3]}"

        results.append(
            {
                "test_id": tc["test_id"],
                "test_case": tc["test_case"],
                "expected": tc["expected"],
                "observed": observed,
                "pass_fail": status,
                "evidence": evidence_ref,
            }
        )

        log_lines.extend(
            [
                f"--- [{tc['test_id']}] {tc['test_case']} ---",
                f"Command   : python3 {' '.join(tc['cmd'][1:])}",
                f"Exit Code : {rc}",
                f"Status    : {status}",
                "Output    :",
                out,
                "",
            ]
        )

    LOG_FILE.parent.mkdir(parents=True, exist_ok=True)
    LOG_FILE.write_text("\n".join(log_lines), encoding="utf-8")

    RESULTS_CSV.parent.mkdir(parents=True, exist_ok=True)
    with RESULTS_CSV.open("w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(
            f, fieldnames=["test_id", "test_case", "expected", "observed", "pass_fail", "evidence"]
        )
        w.writeheader()
        w.writerows(results)

    print(f"Task 04 validation complete: {sum(1 for r in results if r['pass_fail'] == 'PASS')}/{len(results)} tests passed.")
    return 0 if all_passed else 1


if __name__ == "__main__":
    sys.exit(main())
