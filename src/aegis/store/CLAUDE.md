# store/ - Role C only
Read the root CLAUDE.md first (rules R1-R17). This file only adds local rules.
- SQLite via stdlib sqlite3. API is frozen for A/B (plans/03 C-02). save_finding must refuse to downgrade confirmed -> suspected (R1).
- Store JSON of the contract models + indexed columns; never hand-edit rows.
- Plan: C-02.
