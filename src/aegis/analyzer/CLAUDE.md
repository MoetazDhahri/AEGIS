# analyzer/ - Role A only
Read the root CLAUDE.md first (rules R1-R17). This file only adds local rules.
- PURE and DETERMINISTIC: no LLM (R2), no I/O, no clock, no random, no network (R15). Enforced by tests/test_architecture.py.
- Never read eval_data/ground_truth (R8). Never set status=confirmed (R1).
- Emit Finding(status=suspected); severity comes from the deterministic table in severity.py (D-103).
- Every finding needs a template explanation that works with no LLM and names every path node (R13).
- Plan: plans/01-ROLE-A-ANALYZER.md (tasks A-01..A-09, A-15).
