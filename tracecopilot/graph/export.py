"""PyVis HTML export built directly on ``Network.from_nx``."""

from __future__ import annotations

from pathlib import Path

import networkx as nx
from pyvis.network import Network

from tracecopilot.domain import CaseBundle, Finding
from tracecopilot.graph.builder import GraphMetadata, build_transaction_graph


def render_pyvis_html(
    graph: nx.MultiDiGraph,
    *,
    height: str = "640px",
    width: str = "100%",
) -> str:
    """Render ``graph`` into standalone PyVis HTML using ``Network.from_nx``."""
    net = Network(
        height=height,
        width=width,
        directed=True,
        notebook=False,
        cdn_resources="in_line",
    )
    net.from_nx(graph)
    return str(net.generate_html(notebook=False))


def export_graph_html(
    bundle: CaseBundle,
    findings: list[Finding],
    output_path: Path,
    *,
    height: str = "640px",
    width: str = "100%",
) -> tuple[Path, GraphMetadata]:
    """Build the case graph, write PyVis HTML to ``output_path``, and return path + metadata."""
    graph, meta = build_transaction_graph(bundle, findings)
    html_text = render_pyvis_html(graph, height=height, width=width)
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(html_text, encoding="utf-8")
    return output_path, meta
