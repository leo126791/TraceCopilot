"""Draft STR report rendering (Jinja2 + WeasyPrint)."""

from tracecopilot.report.renderer import (
    FIXED_FOOTER_DISCLAIMER,
    export_report_pdf,
    render_report_html,
)
from tracecopilot.report.typology import (
    DEFAULT_TYPOLOGY_PATH,
    TypologyEntry,
    load_typology_reference,
)

__all__ = [
    "DEFAULT_TYPOLOGY_PATH",
    "FIXED_FOOTER_DISCLAIMER",
    "TypologyEntry",
    "export_report_pdf",
    "load_typology_reference",
    "render_report_html",
]
