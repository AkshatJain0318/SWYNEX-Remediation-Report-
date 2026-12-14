# Remediation Memo — Authorized Practice Lab Audit (Simulated)

**To:** Practice Lab Security Audit Review Panel (Swynex Technologies)  
**From:** Akshat Jain (`AkshatJain0318`), Security Analyst Intern  
**Date:** 2026-12-14  
**Project:** Curriculum V2 / Task 04 — Write Remediation Report  
**Data Classification:** Synthetic Practice Data Only (Local Authorized Lab — Zero PII / Zero Production Systems)

## 1. Executive Summary

Across Tasks 01 through 03, all **24 synthetic lab events** (`EVENT-0001` through `EVENT-0024`) across the three authorized local lab assets (`LAB-01`, `LAB-02`, `LAB-03`) were inventoried, triaged for false positives, and consolidated into **5 Defensive Findings (`DF-01` through `DF-05`)**. This memo prioritizes those findings into **3 remediation tiers (`P1` Immediate, `P2` Short-Term, `P3` Planned)** and defines exact, objective **retest evidence criteria** required before closing each item.

## 2. Prioritized Remediation Roadmap & Retest Evidence

| ID | Finding | Priority | SLA | Affected Assets | Remediation Action | Required Retest Evidence (Pass Criteria) |
| :--- | :--- | :---: | :---: | :--- | :--- | :--- |
| `REM-01` | `DF-01` (High) | **P1 - Immediate** | 7 days | `LAB-01; LAB-02; LAB-03` | Enforce two-person change-control approval, immutable baseline templates, and automated drift rollback alerts for all high-severity configuration changes. | Unapproved high-severity config change results in decision=deny; 0 high-severity configuration_change records remain in decision=allow without change approval or stale review > 24h. |
| `REM-02` | `DF-02` (High) | **P1 - Immediate** | 7 days | `LAB-01; LAB-02; LAB-03` | Enforce MFA, least-privilege administrative login policies, and an automated 4-hour SOC triage SLA for all high-severity authentication events. | Non-MFA privileged login returns decision=deny; MFA-verified login logs approval context; 0 high-severity login events remain in decision=review beyond 4 hours. |
| `REM-03` | `DF-03` (Medium) | **P2 - Short-Term** | 14 days | `LAB-01; LAB-02` | Audit and reorder RBAC/ACL policies on LAB-01 and LAB-02 so access_denied alerts cannot contradict allow policy decisions, and prioritize high-severity denial reviews. | 0 records exhibit the contradictory state (event_type=access_denied AND decision=allow); 100% of high-severity access_denied events are triaged with documented outcome. |
| `REM-04` | `DF-04` (Low) | **P3 - Planned** | 30 days | `LAB-02; LAB-03` | Tag approved maintenance windows and tune noisy low/medium configuration_change rules on LAB-02 and LAB-03 to reduce alert fatigue while retaining full audit logging. | LAB-02 false-positive rate drops below 20.0% (down from 50.0% Task 02 baseline) with 100% of maintenance changes still logged in the audit trail. |
| `REM-05` | `DF-05` (Low) | **P3 - Planned** | 30 days | `LAB-01; LAB-02; LAB-03` | Establish tiered SOC triage SLAs (24h medium, 72h low) and weekly compliance reviews to clear aging review backlogs across LAB-01, LAB-02, and LAB-03. | 0 open decision=review items exceed 24h (medium) or 72h (low); 100% of closed items include analyst disposition rationale. |

## 3. Detailed Remediation & Verification Protocol

### REM-01 (P1 - Immediate — Target SLA: 7 days) | Linked Finding: `DF-01`
- **Scope & Evidence Events (4):** `LAB-01; LAB-02; LAB-03` — `EVENT-0003; EVENT-0008; EVENT-0012; EVENT-0022`
- **Assigned Synthetic Owners:** `SYNTH-OWN-02; SYNTH-OWN-03; SYNTH-OWN-01`
- **Defensive Remediation:** Enforce two-person change-control approval, immutable baseline templates, and automated drift rollback alerts for all high-severity configuration changes.
- **Retest Procedure:** Submit an unapproved synthetic high-severity configuration_change on LAB-02 and LAB-03 in the local sandbox, then replay an approved change with a documented ticket ID.
- **Closure Gate (Pass Criteria):** Unapproved high-severity config change results in decision=deny; 0 high-severity configuration_change records remain in decision=allow without change approval or stale review > 24h.
- **Current Status:** Pending Retest (Post-Fix) *(not marked passed until post-fix retest evidence is observed)*

### REM-02 (P1 - Immediate — Target SLA: 7 days) | Linked Finding: `DF-02`
- **Scope & Evidence Events (4):** `LAB-01; LAB-02; LAB-03` — `EVENT-0004; EVENT-0005; EVENT-0014; EVENT-0020`
- **Assigned Synthetic Owners:** `SYNTH-OWN-01; SYNTH-OWN-02; SYNTH-OWN-03`
- **Defensive Remediation:** Enforce MFA, least-privilege administrative login policies, and an automated 4-hour SOC triage SLA for all high-severity authentication events.
- **Retest Procedure:** Run a synthetic privileged login attempt without MFA against LAB-01 and LAB-02, followed by an MFA-verified login and SLA alert timer check.
- **Closure Gate (Pass Criteria):** Non-MFA privileged login returns decision=deny; MFA-verified login logs approval context; 0 high-severity login events remain in decision=review beyond 4 hours.
- **Current Status:** Pending Retest (Post-Fix) *(not marked passed until post-fix retest evidence is observed)*

### REM-03 (P2 - Short-Term — Target SLA: 14 days) | Linked Finding: `DF-03`
- **Scope & Evidence Events (4):** `LAB-01; LAB-02` — `EVENT-0001; EVENT-0013; EVENT-0017; EVENT-0024`
- **Assigned Synthetic Owners:** `SYNTH-OWN-01; SYNTH-OWN-02`
- **Defensive Remediation:** Audit and reorder RBAC/ACL policies on LAB-01 and LAB-02 so access_denied alerts cannot contradict allow policy decisions, and prioritize high-severity denial reviews.
- **Retest Procedure:** Replay synthetic access_denied test cases (mirroring EVENT-0001 and EVENT-0024) and verify policy-engine output consistency.
- **Closure Gate (Pass Criteria):** 0 records exhibit the contradictory state (event_type=access_denied AND decision=allow); 100% of high-severity access_denied events are triaged with documented outcome.
- **Current Status:** Pending Retest (Post-Fix) *(not marked passed until post-fix retest evidence is observed)*

### REM-04 (P3 - Planned — Target SLA: 30 days) | Linked Finding: `DF-04`
- **Scope & Evidence Events (3):** `LAB-02; LAB-03` — `EVENT-0007; EVENT-0010; EVENT-0015`
- **Assigned Synthetic Owners:** `SYNTH-OWN-02; SYNTH-OWN-03`
- **Defensive Remediation:** Tag approved maintenance windows and tune noisy low/medium configuration_change rules on LAB-02 and LAB-03 to reduce alert fatigue while retaining full audit logging.
- **Retest Procedure:** Execute the Task 02 false-positive analyzer on a post-tuning synthetic log batch covering routine Installation, Consultation, and Repair maintenance changes.
- **Closure Gate (Pass Criteria):** LAB-02 false-positive rate drops below 20.0% (down from 50.0% Task 02 baseline) with 100% of maintenance changes still logged in the audit trail.
- **Current Status:** Pending Retest (Post-Fix) *(not marked passed until post-fix retest evidence is observed)*

### REM-05 (P3 - Planned — Target SLA: 30 days) | Linked Finding: `DF-05`
- **Scope & Evidence Events (9):** `LAB-01; LAB-02; LAB-03` — `EVENT-0002; EVENT-0006; EVENT-0009; EVENT-0011; EVENT-0016; EVENT-0018; EVENT-0019; EVENT-0021; EVENT-0023`
- **Assigned Synthetic Owners:** `SYNTH-OWN-01; SYNTH-OWN-02; SYNTH-OWN-03`
- **Defensive Remediation:** Establish tiered SOC triage SLAs (24h medium, 72h low) and weekly compliance reviews to clear aging review backlogs across LAB-01, LAB-02, and LAB-03.
- **Retest Procedure:** Export a weekly synthetic triage queue snapshot and verify open review age against tiered SLA thresholds.
- **Closure Gate (Pass Criteria):** 0 open decision=review items exceed 24h (medium) or 72h (low); 100% of closed items include analyst disposition rationale.
- **Current Status:** Pending Retest (Post-Fix) *(not marked passed until post-fix retest evidence is observed)*

## 4. Key Assumptions, Decisions & Limitations

- **Priority Ordering:** `P1` items (`REM-01`, `REM-02`) address high-severity configuration and login controls where unauthorized changes or access carry the highest simulated impact; `P2` (`REM-03`) resolves contradictory RBAC/ACL logic; `P3` (`REM-04`, `REM-05`) reduces `LAB-02`'s 50% false-positive rate and clears the aging review backlog.
- **Evidence-Before-Closure Rule:** Every remediation item starts as `Pending Retest (Post-Fix)` and may only be closed once observed synthetic retest logs verify the pass criteria above.
- **Limitations:** Because `practice-data.csv` is synthetic and lacks timestamps, host patch levels, or packet captures, SLAs and retest procedures are defined at the control-plane and log-validation level for the local authorized lab only.
