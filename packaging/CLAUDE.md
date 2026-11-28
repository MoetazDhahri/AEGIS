# packaging/ - Role C only
Read the root CLAUDE.md first (rules R1-R17). This file only adds local rules.
- Builds `aegis.exe` with PyInstaller. **Do not run `build_exe.ps1` or PyInstaller unless the user asks** (root CLAUDE.md section 15).
- The spec must never embed `.env`, `eval_data/ground_truth/`, `SPLIT.lock`, tests, docs or caches (T30). UPX stays off.
- New runtime data files must be added to `datas` in `aegis.spec`. The build script must keep its smoke test (`version`, `doctor`).
- `version_info.txt` is generated and gitignored. Spec: docs/DISTRIBUTION.md sections 1, 2, 6.
