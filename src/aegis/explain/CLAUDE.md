# explain/ - Role A only
Read the root CLAUDE.md first (rules R1-R17). This file only adds local rules.
- LLM allowed here (R2) but its output is untrusted: validate (all path nodes mentioned, <=120 words, plain language), retry <=2, then fall back to the template. Set explanation_source honestly.
- Explanations must never claim a suspected finding is real (R14).
- Plan: A-10.
