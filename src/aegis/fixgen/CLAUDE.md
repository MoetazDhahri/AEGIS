# fixgen/ - Role A only
Read the root CLAUDE.md first (rules R1-R17). This file only adds local rules.
- draft.py may call the LLM; validate.py and templates.py must not (R2).
- Every policy must pass fixgen.validate.is_tightening before use (R17); invalid LLM drafts fall back to templates.
- Every rule needs a plain-language rationale (R13). Max 3 revisions per policy.
- Never write a policy into a target's real config (R7).
- Plan: A-12, A-13.
