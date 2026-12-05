"""Self-contained SVG export for shortest-path results."""

import html
from pathlib import Path
from typing import Sequence

from .model import Node, NodeKind

_COLORS = {
    NodeKind.USER: "#dbeafe",
    NodeKind.GROUP: "#ede9fe",
    NodeKind.SERVICE_ACCOUNT: "#fef3c7",
    NodeKind.ROLE: "#dcfce7",
    NodeKind.RESOURCE: "#fee2e2",
}


def write_paths_html(
    output_path: Path,
    title: str,
    action: str,
    paths: Sequence[Sequence[Node]],
) -> None:
    """Write an offline HTML page visualizing the supplied directed paths."""
    html_suffixes = {".html", ".htm"}
    if output_path.suffix.lower() not in html_suffixes:
        raise ValueError("HTML export path must end in .html or .htm")
    if output_path.resolve().suffix.lower() not in html_suffixes:
        raise ValueError("HTML export must not overwrite a non-HTML file")
    safe_title = html.escape(title, quote=True)
    safe_action = html.escape(action, quote=True)
    normalized_paths = [tuple(path) for path in paths if path]
    width = max(760, 80 + max((len(path) for path in normalized_paths), default=1) * 210)
    height = max(180, 70 + len(normalized_paths) * 100)

    svg_parts = [
        '<svg role="img" aria-label="Permission paths" viewBox="0 0 {} {}" '
        'xmlns="http://www.w3.org/2000/svg">'.format(width, height),
        "<defs><marker id=\"arrow\" markerWidth=\"10\" markerHeight=\"8\" "
        'refX="9" refY="4" orient="auto"><path d="M0,0 L10,4 L0,8 Z" '
        'fill="#64748b"/></marker></defs>',
    ]

    for row_index, path in enumerate(normalized_paths):
        y = 35 + row_index * 100
        svg_parts.append(
            '<text x="12" y="{}" class="path-label">Path {}</text>'.format(
                y + 34, row_index + 1
            )
        )
        for column_index, node in enumerate(path):
            x = 70 + column_index * 210
            if column_index:
                previous_x = x - 210 + 170
                svg_parts.append(
                    '<line x1="{}" y1="{}" x2="{}" y2="{}" '
                    'class="edge" marker-end="url(#arrow)"/>'.format(
                        previous_x, y + 29, x - 8, y + 29
                    )
                )
            label = node.name or node.id
            short_label = label if len(label) <= 23 else label[:20] + "..."
            svg_parts.append(
                '<g><title>{}</title><rect x="{}" y="{}" width="170" '
                'height="58" rx="8" fill="{}" class="node"/>'
                '<text x="{}" y="{}" class="node-name">{}</text>'
                '<text x="{}" y="{}" class="node-kind">{}</text></g>'.format(
                    html.escape(label, quote=True),
                    x,
                    y,
                    _COLORS[node.kind],
                    x + 10,
                    y + 23,
                    html.escape(short_label, quote=True),
                    x + 10,
                    y + 43,
                    html.escape(node.kind.value, quote=True),
                )
            )
    if not normalized_paths:
        svg_parts.append(
            '<text x="30" y="90" class="empty">No paths found for this query.</text>'
        )
    svg_parts.append("</svg>")

    document = """<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{title}</title>
<style>
body {{ margin: 0; padding: 2rem; background: #f8fafc; color: #0f172a;
       font: 15px system-ui, sans-serif; }}
header {{ margin-bottom: 1.5rem; }}
h1 {{ margin: 0 0 .4rem; font-size: 1.5rem; }}
.meta {{ color: #475569; }}
svg {{ max-width: 100%; height: auto; overflow: visible; }}
.node {{ stroke: #94a3b8; stroke-width: 1.5; }}
.edge {{ stroke: #64748b; stroke-width: 2; }}
.node-name {{ fill: #0f172a; font-size: 13px; font-weight: 600; }}
.node-kind, .path-label, .empty {{ fill: #475569; font-size: 11px; }}
</style>
</head>
<body>
<header><h1>{title}</h1><div class="meta">Action: {action}</div></header>
{svg}
</body>
</html>
""".format(
        title=safe_title,
        action=safe_action,
        svg="\n".join(svg_parts),
    )
    output_path.write_text(document, encoding="utf-8")
