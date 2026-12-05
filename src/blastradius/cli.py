"""Command-line interface for Kubernetes RBAC analysis."""

import json
from pathlib import Path
from typing import Dict, Optional, Sequence, Set

import typer
from rich.console import Console
from rich.table import Table

from .benchmark import run_benchmark
from .graphblas_engine import GraphBLASEngine
from .html_export import write_paths_html
from .model import AccessGraph, Node, NodeKind
from .parsers import KubernetesRBACError, parse_kubernetes_rbac

app = typer.Typer(
    no_args_is_help=True,
    add_completion=False,
    help="Analyze Kubernetes RBAC permissions locally.",
)

_PRINCIPAL_KINDS = {
    NodeKind.USER,
    NodeKind.GROUP,
    NodeKind.SERVICE_ACCOUNT,
}


@app.command()
def user(
    input_path: Path = typer.Argument(
        ...,
        exists=True,
        file_okay=True,
        dir_okay=True,
        readable=True,
        resolve_path=True,
    ),
    principal: str = typer.Argument(..., help="Principal name or canonical node ID."),
    action: str = typer.Option("get", "--action", help="Kubernetes verb to analyze."),
    output_format: str = typer.Option(
        "text", "--format", help="Output format: text or json."
    ),
    export_html: Optional[Path] = typer.Option(
        None, "--export-html", help="Write a standalone SVG path visualization."
    ),
) -> None:
    """Show resource targets reachable by a principal."""
    _validate_format(output_format)
    _validate_action(action)
    graph = _load_graph(input_path)
    source = _resolve_node(graph, principal, _PRINCIPAL_KINDS, "principal")
    paths = GraphBLASEngine(graph, action).paths_from(source.id)
    nodes_by_id = _nodes_by_id(graph)
    resources = [
        (node, paths[node_id])
        for node_id, node in nodes_by_id.items()
        if node_id in paths and node.kind is NodeKind.RESOURCE
    ]
    resources.sort(key=lambda item: (item[0].name or item[0].id, item[0].id))

    payload = {
        "command": "user",
        "action": action,
        "principal": _node_payload(source),
        "resources": [
            {
                "resource": _node_payload(resource),
                "path": [_node_payload(nodes_by_id[node_id]) for node_id in path],
            }
            for resource, path in resources
        ],
    }
    if export_html is not None:
        _write_html(
            export_html,
            "Blast radius for {}".format(_display(source)),
            action,
            [
                [nodes_by_id[node_id] for node_id in path]
                for _, path in resources
            ],
        )
    if _emit(payload, output_format):
        return

    console = Console(markup=False, highlight=False)
    console.print(
        "Resource targets reachable by {} for action {!r}:".format(
            _display(source), action
        )
    )
    if not resources:
        console.print("No reachable resource targets.")
        return
    table = Table("Resource target", "Shortest path")
    for resource, path in resources:
        table.add_row(
            _display(resource),
            " -> ".join(_display(nodes_by_id[node_id]) for node_id in path),
        )
    console.print(table)


@app.command()
def audit(
    input_path: Path = typer.Argument(
        ...,
        exists=True,
        file_okay=True,
        dir_okay=True,
        readable=True,
        resolve_path=True,
    ),
    target: str = typer.Option(
        ...,
        "--target",
        help="Resource name, display name, or canonical node ID.",
    ),
    action: str = typer.Option("get", "--action", help="Kubernetes verb to analyze."),
    output_format: str = typer.Option(
        "text", "--format", help="Output format: text or json."
    ),
    export_html: Optional[Path] = typer.Option(
        None, "--export-html", help="Write a standalone SVG path visualization."
    ),
    fail_on_access: bool = typer.Option(
        False,
        "--fail-on-access",
        help="Exit with status 1 when any principal can reach the target.",
    ),
) -> None:
    """List principals with a path to a resource target."""
    _validate_format(output_format)
    _validate_action(action)
    graph = _load_graph(input_path)
    target_node = _resolve_node(graph, target, {NodeKind.RESOURCE}, "resource target")
    paths = GraphBLASEngine(graph, action).paths_to(target_node.id)
    nodes_by_id = _nodes_by_id(graph)
    principals = [
        (nodes_by_id[node_id], path)
        for node_id, path in paths.items()
        if nodes_by_id[node_id].kind in _PRINCIPAL_KINDS
    ]
    principals.sort(key=lambda item: (item[0].name or item[0].id, item[0].id))

    payload = {
        "command": "audit",
        "action": action,
        "target": _node_payload(target_node),
        "access_found": bool(principals),
        "principals": [
            {
                "principal": _node_payload(principal),
                "path": [_node_payload(nodes_by_id[node_id]) for node_id in path],
            }
            for principal, path in principals
        ],
    }
    if export_html is not None:
        _write_html(
            export_html,
            "Access audit for {}".format(_display(target_node)),
            action,
            [
                [nodes_by_id[node_id] for node_id in path]
                for _, path in principals
            ],
        )
    if not _emit(payload, output_format):
        console = Console(markup=False, highlight=False)
        console.print(
            "Principals that can reach {} for action {!r}:".format(
                _display(target_node), action
            )
        )
        if not principals:
            console.print("No principals can reach this target.")
        else:
            table = Table("Principal", "Kind", "Shortest path")
            for principal, path in principals:
                table.add_row(
                    _display(principal),
                    principal.kind.value,
                    " -> ".join(_display(nodes_by_id[node_id]) for node_id in path),
                )
            console.print(table)

    if fail_on_access and principals:
        raise typer.Exit(code=1)


@app.command()
def explain(
    input_path: Path = typer.Argument(
        ...,
        exists=True,
        file_okay=True,
        dir_okay=True,
        readable=True,
        resolve_path=True,
    ),
    source: str = typer.Option(..., "--source", help="Source name or canonical node ID."),
    target: str = typer.Option(..., "--target", help="Target name or canonical node ID."),
    action: str = typer.Option("get", "--action", help="Kubernetes verb to analyze."),
    output_format: str = typer.Option(
        "text", "--format", help="Output format: text or json."
    ),
    export_html: Optional[Path] = typer.Option(
        None, "--export-html", help="Write a standalone SVG path visualization."
    ),
) -> None:
    """Show the shortest path between two nodes, if one exists."""
    _validate_format(output_format)
    _validate_action(action)
    graph = _load_graph(input_path)
    source_node = _resolve_node(graph, source, None, "source")
    target_node = _resolve_node(graph, target, None, "target")
    path = GraphBLASEngine(graph, action).paths_from(source_node.id).get(target_node.id)
    nodes_by_id = _nodes_by_id(graph)
    payload = {
        "command": "explain",
        "action": action,
        "source": _node_payload(source_node),
        "target": _node_payload(target_node),
        "reachable": path is not None,
        "path": (
            [_node_payload(nodes_by_id[node_id]) for node_id in path]
            if path is not None
            else None
        ),
    }
    if export_html is not None:
        _write_html(
            export_html,
            "Access path from {} to {}".format(
                _display(source_node), _display(target_node)
            ),
            action,
            [[nodes_by_id[node_id] for node_id in path] if path is not None else []],
        )
    if _emit(payload, output_format):
        return

    console = Console(markup=False, highlight=False)
    if path is None:
        console.print(
            "No path found from {} to {} for action {!r}.".format(
                _display(source_node), _display(target_node), action
            )
        )
    else:
        console.print(
            " -> ".join(_display(nodes_by_id[node_id]) for node_id in path)
        )


@app.command()
def benchmark(
    users: int = typer.Option(10000, "--users", help="Synthetic user count."),
    groups: int = typer.Option(500, "--groups", help="Synthetic group count."),
    roles: int = typer.Option(500, "--roles", help="Synthetic role count."),
    resources: int = typer.Option(1000, "--resources", help="Synthetic resource count."),
    grants_per_role: int = typer.Option(
        3, "--grants-per-role", help="Grants generated for each role."
    ),
    group_depth: Optional[int] = typer.Option(
        None,
        "--group-depth",
        help="Maximum nested group levels; default uses a binary tree.",
    ),
    groups_per_user: int = typer.Option(
        1, "--groups-per-user", help="Group memberships generated per user."
    ),
    roles_per_group: int = typer.Option(
        1, "--roles-per-group", help="Role bindings generated per group."
    ),
    queries: int = typer.Option(25, "--queries", help="Queries per direction."),
    batch_size: int = typer.Option(
        1000, "--batch-size", help="Number of principals in the multi-source query."
    ),
    repeats: int = typer.Option(3, "--repeats", help="Timing repetitions."),
    seed: int = typer.Option(42, "--seed", help="Deterministic data/query seed."),
    action: str = typer.Option("read", "--action", help="Action to benchmark."),
    output_format: str = typer.Option(
        "text", "--format", help="Output format: text or json."
    ),
) -> None:
    """Compare traversal and GraphBLAS on synthetic permission graphs."""
    _validate_format(output_format)
    _validate_action(action)
    try:
        report = run_benchmark(
            user_count=users,
            group_count=groups,
            role_count=roles,
            resource_count=resources,
            grants_per_role=grants_per_role,
            query_count=queries,
            batch_size=batch_size,
            repeats=repeats,
            seed=seed,
            action=action,
            group_depth=group_depth,
            groups_per_user=groups_per_user,
            roles_per_group=roles_per_group,
        )
    except (TypeError, ValueError) as error:
        raise typer.BadParameter(str(error)) from error

    if _emit(report, output_format):
        return

    dataset = report["dataset"]
    console = Console(markup=False, highlight=False)
    console.print(
        "Correctness: matched | {} nodes, {} edges | generation {:.3f}s".format(
            dataset["nodes"], dataset["edges"], dataset["generation_seconds"]
        )
    )
    console.print(
        "Topology: depth {} ({}), {} groups/user, {} roles/group, "
        "{} grants/role; batch {} principals".format(
            dataset["group_depth"],
            dataset["group_depth_model"],
            dataset["groups_per_user"],
            dataset["roles_per_group"],
            dataset["grants_per_role"],
            report["batched_source_count"],
        )
    )
    table = Table(
        "Direction",
        "Queries",
        "Traversal query",
        "GraphBLAS query",
        "Query speedup",
        "End-to-end speedup",
    )
    for direction, label in (
        ("forward", "single-source forward"),
        ("reverse", "single-target reverse"),
        ("batched_forward", "multi-source forward"),
        ("batched_resources_forward", "multi-source resources"),
        ("batched_resource_counts_forward", "multi-source resource counts"),
    ):
        result = report[direction]
        table.add_row(
            label,
            str(result["queries"]),
            "{:.6f}s".format(result["traversal_batch_seconds"]),
            "{:.6f}s".format(result["graphblas_batch_seconds"]),
            _format_speedup(result["query_only_speedup"]),
            _format_speedup(result["end_to_end_speedup"]),
        )
    console.print(table)
    profile = report["batched_forward"]["profile"]
    console.print(
        "Multi-source GraphBLAS phases ({} mxm operations, {} reachable pairs): "
        "mxm {:.3f}ms | visited updates {:.3f}ms | COO {:.3f}ms | "
        "frontier construction {:.3f}ms | result sets {:.3f}ms".format(
            profile["matrix_multiply_count"],
            profile["result_pair_count"],
            profile["matrix_multiply_seconds"] * 1000,
            profile["visited_update_seconds"] * 1000,
            profile["coordinate_extraction_seconds"] * 1000,
            profile["frontier_construction_seconds"] * 1000,
            profile["result_materialization_seconds"] * 1000,
        )
    )
    resource_profile = report["batched_resources_forward"]["profile"]
    console.print(
        "Resource-only results: {} pairs returned from {} visited pairs; "
        "coordinate extraction {:.3f}ms | result sets {:.3f}ms".format(
            resource_profile["result_pair_count"],
            resource_profile["visited_pair_count"],
            resource_profile["coordinate_extraction_seconds"] * 1000,
            resource_profile["result_materialization_seconds"] * 1000,
        )
    )
    count_profile = report["batched_resource_counts_forward"]["profile"]
    console.print(
        "Resource counts: {} total resources across {} principals; "
        "GraphBLAS reduction {:.3f}ms".format(
            count_profile["result_pair_count"],
            report["batched_resource_counts_forward"]["queries"],
            count_profile["result_reduction_seconds"] * 1000,
        )
    )


def _load_graph(input_path: Path) -> AccessGraph:
    if input_path.is_file():
        if input_path.suffix.lower() not in {".yaml", ".yml"}:
            raise typer.BadParameter("input file must have a .yaml or .yml extension")
        files = [input_path]
    elif input_path.is_dir():
        files = sorted(
            path
            for path in input_path.rglob("*")
            if path.is_file() and path.suffix.lower() in {".yaml", ".yml"}
        )
        if not files:
            raise typer.BadParameter("input directory contains no YAML files")
    else:
        raise typer.BadParameter("input path does not exist")

    try:
        contents = [path.read_text(encoding="utf-8") for path in files]
    except (OSError, UnicodeError) as error:
        raise typer.BadParameter("could not read input: {}".format(error)) from error

    try:
        return parse_kubernetes_rbac("\n---\n".join(contents))
    except KubernetesRBACError as error:
        raise typer.BadParameter(str(error)) from error


def _resolve_node(
    graph: AccessGraph,
    selector: str,
    allowed_kinds: Optional[Set[NodeKind]],
    label: str,
) -> Node:
    nodes_by_id = _nodes_by_id(graph)
    exact = nodes_by_id.get(selector)
    if exact is not None:
        candidates = [exact]
    else:
        candidates = [
            node
            for node in graph.nodes
            if node.name == selector
            or (
                node.kind is NodeKind.RESOURCE
                and node.name is not None
                and node.name.rsplit("/", 1)[-1] == selector
            )
        ]

    if allowed_kinds is not None:
        candidates = [node for node in candidates if node.kind in allowed_kinds]
    if not candidates:
        raise typer.BadParameter("no {} matches {!r}".format(label, selector))
    if len(candidates) > 1:
        choices = ", ".join(sorted(node.id for node in candidates))
        raise typer.BadParameter(
            "ambiguous {}; use a full display name or node ID. Matches: {}".format(
                label, choices
            )
        )
    return candidates[0]


def _nodes_by_id(graph: AccessGraph) -> Dict[str, Node]:
    return {node.id: node for node in graph.nodes}


def _write_html(
    output_path: Path,
    title: str,
    action: str,
    paths: Sequence[Sequence[Node]],
) -> None:
    try:
        write_paths_html(output_path, title, action, paths)
    except (OSError, ValueError) as error:
        raise typer.BadParameter("could not write HTML export: {}".format(error)) from error


def _node_payload(node: Node) -> Dict[str, Optional[str]]:
    return {
        "id": node.id,
        "kind": node.kind.value,
        "name": node.name,
        "namespace": node.namespace,
    }


def _display(node: Node) -> str:
    return node.name or node.id


def _emit(payload: Dict[str, object], output_format: str) -> bool:
    if output_format == "json":
        typer.echo(json.dumps(payload, ensure_ascii=False, indent=2))
        return True
    return False


def _validate_format(output_format: str) -> None:
    if output_format not in {"text", "json"}:
        raise typer.BadParameter("format must be either 'text' or 'json'")


def _format_speedup(value: Optional[float]) -> str:
    if value is None:
        return "n/a"
    return "{:.2f}x".format(value)


def _validate_action(action: str) -> None:
    if not action or action.strip() != action:
        raise typer.BadParameter("action must be non-empty and have no surrounding whitespace")


if __name__ == "__main__":
    app()
