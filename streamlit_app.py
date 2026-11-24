"""Root-level Streamlit Cloud entrypoint forwarding to ``tracecopilot.ui.app.main``."""

from __future__ import annotations

from tracecopilot.ui.app import main

if __name__ == "__main__":
    main()
