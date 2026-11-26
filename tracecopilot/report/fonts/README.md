# Bundled CJK Fonts Directory (`tracecopilot/report/fonts/`)

Per `docs/decisions/ADR-0005-report-draft-mapping.md`:
- When a `.otf`, `.ttf`, or `.woff2` CJK font file (e.g., `NotoSansCJKtc-Regular.otf` alongside its SIL Open Font License `OFL.txt`) is placed in this directory, `tracecopilot/report/renderer.py` automatically embeds it via `@font-face` (`TraceCopilotCJK`) when rendering STR draft PDFs with WeasyPrint.
- When no local font binary is placed here, `str_draft.html` falls back to system CJK fonts (`Noto Sans CJK TC` via `fonts-noto-cjk` on Linux / Streamlit Cloud, `Microsoft JhengHei` on Windows, `PingFang TC` on macOS).
