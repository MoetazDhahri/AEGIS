# evaluation/ - Role B only
Read the root CLAUDE.md first (rules R1-R17). This file only adds local rules.
- The only package allowed to read eval_data/ground_truth (R8). Held-out runs verify eval_data/SPLIT.lock hashes first and refuse on mismatch.
- metrics.py is deterministic and LLM-free. Report k/n + Wilson 95% intervals, never bare percentages. Keep failed runs.
- baselines.py is the single documented R2 exemption (naive LLM-judge baseline); nothing else here may import aegis.llm.
- Never tune on held-out (plans/04-EVALUATION.md section 5).
- Plan: B-09..B-12.
