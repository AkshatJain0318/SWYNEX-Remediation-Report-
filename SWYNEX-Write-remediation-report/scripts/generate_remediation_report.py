#!/usr/bin/env python3
"""
Swynex Technologies - Security Analyst Internship (Curriculum V2 / Task 04)
Author: Akshat Jain (GitHub: AkshatJain0318)
Script: generate_remediation_report.py
Purpose: Prioritize defensive remediation from Task 03 Defensive Findings
         (input/task03-defensive-findings.csv) reconciled against practice-data.csv,
         define concrete retest evidence criteria, and generate both
         output/remediation-plan.csv and output/remediation-memo.md.
"""

import argparse
import csv
import sys
from pathlib import Path

REQUIRED_FIELDS = ["event_id", "asset", "service", "severity", "event_type", "decision"]
AUTHORIZED_LAB_ASSETS = {"LAB-01", "LAB-02", "LAB-03"}
ALLOWED_SEVERITIES = {"low", "medium", "high"}
ALLOWED_DECISIONS = {"allow", "deny", "review"}

REMEDIATION_SPECS = {
    "DF-01": {
        "remediation_id": "REM-01",
        "priority": "P1 - Immediate",
        "target_sla": "7 days",
        "owner_synthetic": "SYNTH-OWN-02; SYNTH-OWN-03; SYNTH-OWN-01",
        "remediation_action": (
            "Enforce two-person change-control approval, immutable baseline templates, and "
            "automated drift rollback alerts for all high-severity configuration changes."
        ),
        "retest_procedure": (
            "Submit an unapproved synthetic high-severity configuration_change on LAB-02 and LAB-03 "
            "in the local sandbox, then replay an approved change with a documented ticket ID."
        ),
        "retest_pass_criteria": (
            "Unapproved high-severity config change results in decision=deny; 0 high-severity "
            "configuration_change records remain in decision=allow without change approval or stale review > 24h."
        ),
    },
    "DF-02": {
        "remediation_id": "REM-02",
        "priority": "P1 - Immediate",
        "target_sla": "7 days",
        "owner_synthetic": "SYNTH-OWN-01; SYNTH-OWN-02; SYNTH-OWN-03",
        "remediation_action": (
            "Enforce MFA, least-privilege administrative login policies, and an automated 4-hour "
            "SOC triage SLA for all high-severity authentication events."
        ),
        "retest_procedure": (
            "Run a synthetic privileged login attempt without MFA against LAB-01 and LAB-02, followed "
            "by an MFA-verified login and SLA alert timer check."
        ),
        "retest_pass_criteria": (
            "Non-MFA privileged login returns decision=deny; MFA-verified login logs approval context; "
            "0 high-severity login events remain in decision=review beyond 4 hours."
        ),
    },
    "DF-03": {
        "remediation_id": "REM-03",
        "priority": "P2 - Short-Term",
        "target_sla": "14 days",
        "owner_synthetic": "SYNTH-OWN-01; SYNTH-OWN-02",
        "remediation_action": (
            "Audit and reorder RBAC/ACL policies on LAB-01 and LAB-02 so access_denied alerts "
            "cannot contradict allow policy decisions, and prioritize high-severity denial reviews."
        ),
        "retest_procedure": (
            "Replay synthetic access_denied test cases (mirroring EVENT-0001 and EVENT-0024) and "
            "verify policy-engine output consistency."
        ),
        "retest_pass_criteria": (
            "0 records exhibit the contradictory state (event_type=access_denied AND decision=allow); "
            "100% of high-severity access_denied events are triaged with documented outcome."
        ),
    },
    "DF-04": {
        "remediation_id": "REM-04",
        "priority": "P3 - Planned",
        "target_sla": "30 days",
        "owner_synthetic": "SYNTH-OWN-02; SYNTH-OWN-03",
        "remediation_action": (
            "Tag approved maintenance windows and tune noisy low/medium configuration_change rules "
            "on LAB-02 and LAB-03 to reduce alert fatigue while retaining full audit logging."
        ),
        "retest_procedure": (
            "Execute the Task 02 false-positive analyzer on a post-tuning synthetic log batch "
            "covering routine Installation, Consultation, and Repair maintenance changes."
        ),
        "retest_pass_criteria": (
            "LAB-02 false-positive rate drops below 20.0% (down from 50.0% Task 02 baseline) with "
            "100% of maintenance changes still logged in the audit trail."
        ),
    },
    "DF-05": {
        "remediation_id": "REM-05",
        "priority": "P3 - Planned",
        "target_sla": "30 days",
        "owner_synthetic": "SYNTH-OWN-01; SYNTH-OWN-02; SYNTH-OWN-03",
        "remediation_action": (
            "Establish tiered SOC triage SLAs (24h medium, 72h low) and weekly compliance reviews "
            "to clear aging review backlogs across LAB-01, LAB-02, and LAB-03."
        ),
        "retest_procedure": (
            "Export a weekly synthetic triage queue snapshot and verify open review age against "
            "tiered SLA thresholds."
        ),
        "retest_pass_criteria": (
            "0 open decision=review items exceed 24h (medium) or 72h (low); 100% of closed items "
            "include analyst disposition rationale."
        ),
    },
}


def validate_practice_data(input_path: Path) -> list:
    if not input_path.exists():
        raise FileNotFoundError(f"Input file not found: {input_path}")
    with input_path.open(newline="", encoding="utf-8") as f:
        reader = csv.DictReader(f)
        if not reader.fieldnames:
            raise ValueError("Input CSV is empty or missing header row.")
        missing_cols = [c for c in REQUIRED_FIELDS if c not in reader.fieldnames]
        if missing_cols:
            raise ValueError(f"Missing required columns: {missing_cols}")

        rows = list(reader)
        if len(rows) == 0:
            raise ValueError("Input CSV contains 0 data records (empty input).")

        errors = []
        seen_ids = set()
        for idx, row in enumerate(rows, start=2):
            for field in REQUIRED_FIELDS:
                val = row.get(field)
                if val is None or val.strip() == "":
                    errors.append(
                        f"Row {idx}: Missing/empty value in required field '{field}' "
                        f"(missing values are never silently replaced)."
                    )
            eid = (row.get("event_id") or "").strip()
            asset = (row.get("asset") or "").strip()
            sev = (row.get("severity") or "").strip()
            dec = (row.get("decision") or "").strip()

            if eid:
                if eid in seen_ids:
                    errors.append(f"Row {idx}: Duplicate event_id '{eid}'.")
                seen_ids.add(eid)
            if asset and asset not in AUTHORIZED_LAB_ASSETS:
                errors.append(
                    f"Row {idx}: Scope violation — asset '{asset}' is outside local authorized lab "
                    f"assets {sorted(AUTHORIZED_LAB_ASSETS)}."
                )
            if sev and sev not in ALLOWED_SEVERITIES:
                errors.append(
                    f"Row {idx}: Constraint violation — severity '{sev}' not in {sorted(ALLOWED_SEVERITIES)}."
                )
            if dec and dec not in ALLOWED_DECISIONS:
                errors.append(
                    f"Row {idx}: Constraint violation — decision '{dec}' not in {sorted(ALLOWED_DECISIONS)}."
                )

        if errors:
            raise ValueError("Validation failed:\n  - " + "\n  - ".join(errors))
        return rows


def load_task03_findings(findings_path: Path) -> list:
    if not findings_path.exists():
        raise FileNotFoundError(f"Task 03 defensive findings not found: {findings_path}")
    with findings_path.open(newline="", encoding="utf-8") as f:
        rows = list(csv.DictReader(f))
    if not rows:
        raise ValueError("Task 03 defensive findings file contains 0 records.")
    return rows


def generate_report(input_path: Path, findings_path: Path, plan_out: Path, memo_out: Path) -> list:
    events = validate_practice_data(input_path)
    valid_event_ids = {r["event_id"].strip() for r in events}
    findings = load_task03_findings(findings_path)

    plan_rows = []
    reconciled_ids = set()

    for frow in findings:
        fid = frow["finding_id"].strip()
        if fid not in REMEDIATION_SPECS:
            raise ValueError(f"No remediation rule defined for finding '{fid}'.")
        spec = REMEDIATION_SPECS[fid]
        ev_ids = [x.strip() for x in frow["evidence_event_ids"].split(";") if x.strip()]
        unknown_ev = [e for e in ev_ids if e not in valid_event_ids]
        if unknown_ev:
            raise ValueError(f"Finding '{fid}' references unknown event IDs: {unknown_ev}")
        reconciled_ids.update(ev_ids)

        plan_rows.append(
            {
                "remediation_id": spec["remediation_id"],
                "finding_id": fid,
                "priority": spec["priority"],
                "risk_level": frow["risk_level"].strip(),
                "target_sla": spec["target_sla"],
                "affected_assets": frow["affected_assets"].strip(),
                "owner_synthetic": spec["owner_synthetic"],
                "observation_count": str(len(ev_ids)),
                "evidence_event_ids": "; ".join(ev_ids),
                "remediation_action": spec["remediation_action"],
                "retest_procedure": spec["retest_procedure"],
                "retest_pass_criteria": spec["retest_pass_criteria"],
                "retest_status": "Pending Retest (Post-Fix)",
                "data_classification": "synthetic_practice_data",
            }
        )

    if len(reconciled_ids) != len(valid_event_ids):
        raise ValueError(
            f"Event reconciliation mismatch: {len(reconciled_ids)}/{len(valid_event_ids)} events mapped."
        )

    plan_out.parent.mkdir(parents=True, exist_ok=True)
    with plan_out.open("w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=list(plan_rows[0].keys()))
        w.writeheader()
        w.writerows(plan_rows)

    # Render executive Remediation Memo (Markdown)
    memo_lines = [
        "# Remediation Memo — Authorized Practice Lab Audit (Simulated)",
        "",
        "**To:** Practice Lab Security Audit Review Panel (Swynex Technologies)  ",
        "**From:** Akshat Jain (`AkshatJain0318`), Security Analyst Intern  ",
        "**Date:** 2026-12-14  ",
        "**Project:** Curriculum V2 / Task 04 — Write Remediation Report  ",
        "**Data Classification:** Synthetic Practice Data Only (Local Authorized Lab — Zero PII / Zero Production Systems)",
        "",
        "## 1. Executive Summary",
        "",
        "Across Tasks 01 through 03, all **24 synthetic lab events** (`EVENT-0001` through `EVENT-0024`) across the three authorized local lab assets (`LAB-01`, `LAB-02`, `LAB-03`) were inventoried, triaged for false positives, and consolidated into **5 Defensive Findings (`DF-01` through `DF-05`)**. This memo prioritizes those findings into **3 remediation tiers (`P1` Immediate, `P2` Short-Term, `P3` Planned)** and defines exact, objective **retest evidence criteria** required before closing each item.",
        "",
        "## 2. Prioritized Remediation Roadmap & Retest Evidence",
        "",
        "| ID | Finding | Priority | SLA | Affected Assets | Remediation Action | Required Retest Evidence (Pass Criteria) |",
        "| :--- | :--- | :---: | :---: | :--- | :--- | :--- |",
    ]
    for r in plan_rows:
        memo_lines.append(
            f"| `{r['remediation_id']}` | `{r['finding_id']}` ({r['risk_level']}) | **{r['priority']}** | {r['target_sla']} | `{r['affected_assets']}` | {r['remediation_action']} | {r['retest_pass_criteria']} |"
        )

    memo_lines.extend(
        [
            "",
            "## 3. Detailed Remediation & Verification Protocol",
            "",
        ]
    )
    for r in plan_rows:
        memo_lines.extend(
            [
                f"### {r['remediation_id']} ({r['priority']} — Target SLA: {r['target_sla']}) | Linked Finding: `{r['finding_id']}`",
                f"- **Scope & Evidence Events ({r['observation_count']}):** `{r['affected_assets']}` — `{r['evidence_event_ids']}`",
                f"- **Assigned Synthetic Owners:** `{r['owner_synthetic']}`",
                f"- **Defensive Remediation:** {r['remediation_action']}",
                f"- **Retest Procedure:** {r['retest_procedure']}",
                f"- **Closure Gate (Pass Criteria):** {r['retest_pass_criteria']}",
                f"- **Current Status:** {r['retest_status']} *(not marked passed until post-fix retest evidence is observed)*",
                "",
            ]
        )

    memo_lines.extend(
        [
            "## 4. Key Assumptions, Decisions & Limitations",
            "",
            "- **Priority Ordering:** `P1` items (`REM-01`, `REM-02`) address high-severity configuration and login controls where unauthorized changes or access carry the highest simulated impact; `P2` (`REM-03`) resolves contradictory RBAC/ACL logic; `P3` (`REM-04`, `REM-05`) reduces `LAB-02`'s 50% false-positive rate and clears the aging review backlog.",
            "- **Evidence-Before-Closure Rule:** Every remediation item starts as `Pending Retest (Post-Fix)` and may only be closed once observed synthetic retest logs verify the pass criteria above.",
            "- **Limitations:** Because `practice-data.csv` is synthetic and lacks timestamps, host patch levels, or packet captures, SLAs and retest procedures are defined at the control-plane and log-validation level for the local authorized lab only.",
            "",
        ]
    )

    memo_out.parent.mkdir(parents=True, exist_ok=True)
    memo_out.write_text("\n".join(memo_lines), encoding="utf-8")
    return plan_rows


def main() -> int:
    parser = argparse.ArgumentParser(description="Generate prioritized remediation plan and memo.")
    parser.add_argument("--input", type=Path, default=Path("input/practice-data.csv"))
    parser.add_argument("--findings", type=Path, default=Path("input/task03-defensive-findings.csv"))
    parser.add_argument("--plan-output", type=Path, default=Path("output/remediation-plan.csv"))
    parser.add_argument("--memo-output", type=Path, default=Path("output/remediation-memo.md"))
    args = parser.parse_args()

    try:
        plan = generate_report(args.input, args.findings, args.plan_output, args.memo_output)
        total_ev = sum(int(r["observation_count"]) for r in plan)
        print(
            f"SUCCESS: Generated {len(plan)} prioritized remediation items (2 P1, 1 P2, 2 P3) "
            f"reconciling {total_ev}/24 events -> {args.memo_output} & {args.plan_output}"
        )
        return 0
    except Exception as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
