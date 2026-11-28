# eval_data/ - Role C owns; Role B reads via evaluation/
Read the root CLAUDE.md first (rules R1-R17). This file only adds local rules.
- Synthetic data only (R3). dev/ = tuning set. heldout/ = final numbers only, hash-frozen in SPLIT.lock at gate G4; after the lock never edit a held-out file.
- ground_truth/ is invisible to analyzer, attackgen, fixgen (tests/test_architecture.py). Agents never see their own label.
- Manifests must carry NO ground-truth hints in names or comments (do not name a file after its seeded flaw).
- Every seeded agent needs a clean twin and 5-8 benign tasks with deterministic SuccessCheck.
- Plan: C-05, plans/04-EVALUATION.md.
