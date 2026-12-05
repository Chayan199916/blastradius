"""Correctness-checked traversal versus GraphBLAS benchmark."""

import random
import statistics
import time
from typing import Any, Callable, Dict, List, Optional, Sequence, Set, Tuple, TypeVar

from .engine import TraversalEngine
from .generator import generate_synthetic_graph
from .graphblas_engine import GraphBLASEngine
from .model import NodeKind

Result = TypeVar("Result")


def run_benchmark(
    user_count: int = 10000,
    group_count: int = 500,
    role_count: int = 500,
    resource_count: int = 1000,
    grants_per_role: int = 3,
    query_count: int = 25,
    batch_size: int = 1000,
    repeats: int = 3,
    seed: int = 42,
    action: str = "read",
    group_depth: Optional[int] = None,
    groups_per_user: int = 1,
    roles_per_group: int = 1,
) -> Dict[str, Any]:
    """Benchmark reusable engines on identical deterministic query batches."""
    _require_positive_int(query_count, "query_count")
    _require_positive_int(batch_size, "batch_size")
    _require_positive_int(repeats, "repeats")
    if not isinstance(action, str) or not action or action.strip() != action:
        raise ValueError("action must be a non-empty trimmed string")

    generation_started = time.perf_counter()
    graph = generate_synthetic_graph(
        user_count=user_count,
        group_count=group_count,
        role_count=role_count,
        resource_count=resource_count,
        grants_per_role=grants_per_role,
        seed=seed,
        group_depth=group_depth,
        groups_per_user=groups_per_user,
        roles_per_group=roles_per_group,
    )
    generation_seconds = time.perf_counter() - generation_started

    query_rng = random.Random(seed + 1)
    source_ids = [
        "user-{:06d}".format(index)
        for index in query_rng.sample(range(user_count), min(query_count, user_count))
    ]
    target_ids = [
        "resource-{:06d}".format(index)
        for index in query_rng.sample(
            range(resource_count), min(query_count, resource_count)
        )
    ]
    batch_source_ids = [
        "user-{:06d}".format(index)
        for index in query_rng.sample(
            range(user_count), min(batch_size, user_count)
        )
    ]

    traversal_started = time.perf_counter()
    traversal = TraversalEngine(graph, action)
    traversal_index_seconds = time.perf_counter() - traversal_started

    graphblas_started = time.perf_counter()
    graphblas = GraphBLASEngine(graph, action)
    graphblas_compile_seconds = time.perf_counter() - graphblas_started

    forward = _compare_queries(
        traversal.reachable_from,
        graphblas.reachable_from,
        source_ids,
        repeats,
    )
    reverse = _compare_queries(
        traversal.reachable_to,
        graphblas.reachable_to,
        target_ids,
        repeats,
    )
    batched_forward = _compare_multi_source(
        traversal.reachable_from,
        graphblas.reachable_from_many,
        graphblas.profile_reachable_from_many,
        batch_source_ids,
        repeats,
    )
    resource_ids = {
        node.id for node in graph.nodes if node.kind is NodeKind.RESOURCE
    }
    batched_resources_forward = _compare_multi_source(
        lambda source_id: traversal.reachable_from(source_id).intersection(
            resource_ids
        ),
        graphblas.reachable_resources_from_many,
        graphblas.profile_reachable_resources_from_many,
        batch_source_ids,
        repeats,
    )
    batched_resource_counts_forward = _compare_multi_source(
        traversal.count_reachable_resources_from,
        graphblas.count_resources_from_many,
        graphblas.profile_resource_counts_from_many,
        batch_source_ids,
        repeats,
    )

    forward["traversal_total_seconds"] = (
        traversal_index_seconds + forward["traversal_batch_seconds"]
    )
    forward["graphblas_total_seconds"] = (
        graphblas_compile_seconds + forward["graphblas_batch_seconds"]
    )
    forward["end_to_end_speedup"] = _speedup(
        forward["traversal_total_seconds"], forward["graphblas_total_seconds"]
    )
    reverse["traversal_total_seconds"] = (
        traversal_index_seconds + reverse["traversal_batch_seconds"]
    )
    reverse["graphblas_total_seconds"] = (
        graphblas_compile_seconds + reverse["graphblas_batch_seconds"]
    )
    reverse["end_to_end_speedup"] = _speedup(
        reverse["traversal_total_seconds"], reverse["graphblas_total_seconds"]
    )
    batched_forward["traversal_total_seconds"] = (
        traversal_index_seconds + batched_forward["traversal_batch_seconds"]
    )
    batched_forward["graphblas_total_seconds"] = (
        graphblas_compile_seconds + batched_forward["graphblas_batch_seconds"]
    )
    batched_forward["end_to_end_speedup"] = _speedup(
        batched_forward["traversal_total_seconds"],
        batched_forward["graphblas_total_seconds"],
    )
    batched_resources_forward["traversal_total_seconds"] = (
        traversal_index_seconds
        + batched_resources_forward["traversal_batch_seconds"]
    )
    batched_resources_forward["graphblas_total_seconds"] = (
        graphblas_compile_seconds
        + batched_resources_forward["graphblas_batch_seconds"]
    )
    batched_resources_forward["end_to_end_speedup"] = _speedup(
        batched_resources_forward["traversal_total_seconds"],
        batched_resources_forward["graphblas_total_seconds"],
    )
    batched_resource_counts_forward["traversal_total_seconds"] = (
        traversal_index_seconds
        + batched_resource_counts_forward["traversal_batch_seconds"]
    )
    batched_resource_counts_forward["graphblas_total_seconds"] = (
        graphblas_compile_seconds
        + batched_resource_counts_forward["graphblas_batch_seconds"]
    )
    batched_resource_counts_forward["end_to_end_speedup"] = _speedup(
        batched_resource_counts_forward["traversal_total_seconds"],
        batched_resource_counts_forward["graphblas_total_seconds"],
    )

    return {
        "correctness": "matched",
        "methodology": (
            "reused indexes; all-node, resource-only, and resource-count batches; "
            "build and query times reported separately"
        ),
        "action": action,
        "seed": seed,
        "repeats": repeats,
        "queries_per_direction": {
            "forward": len(source_ids),
            "reverse": len(target_ids),
        },
        "batched_source_count": len(batch_source_ids),
        "dataset": {
            "users": user_count,
            "groups": group_count,
            "roles": role_count,
            "resources": resource_count,
            "group_depth": (
                group_depth if group_depth is not None else group_count.bit_length()
            ),
            "group_depth_model": (
                "layered" if group_depth is not None else "binary_tree"
            ),
            "groups_per_user": groups_per_user,
            "roles_per_group": roles_per_group,
            "grants_per_role": min(grants_per_role, resource_count),
            "grant_edges": role_count * min(grants_per_role, resource_count),
            "nodes": len(graph.nodes),
            "edges": len(graph.edges),
            "generation_seconds": generation_seconds,
        },
        "index_build_seconds": {
            "traversal": traversal_index_seconds,
            "graphblas": graphblas_compile_seconds,
        },
        "forward": forward,
        "reverse": reverse,
        "batched_forward": batched_forward,
        "batched_resources_forward": batched_resources_forward,
        "batched_resource_counts_forward": batched_resource_counts_forward,
    }


def _compare_queries(
    traversal_query: Callable[[str], Set[str]],
    graphblas_query: Callable[[str], Set[str]],
    query_ids: Sequence[str],
    repeats: int,
) -> Dict[str, Any]:
    traversal_seconds, traversal_results = _measure(
        traversal_query, query_ids, repeats
    )
    graphblas_seconds, graphblas_results = _measure(
        graphblas_query, query_ids, repeats
    )
    if traversal_results != graphblas_results:
        raise RuntimeError("GraphBLAS reachability disagrees with traversal baseline")

    query_total = len(query_ids)
    traversal_per_query = traversal_seconds / query_total
    graphblas_per_query = graphblas_seconds / query_total
    return {
        "queries": query_total,
        "traversal_batch_seconds": traversal_seconds,
        "graphblas_batch_seconds": graphblas_seconds,
        "traversal_seconds_per_query": traversal_per_query,
        "graphblas_seconds_per_query": graphblas_per_query,
        "query_only_speedup": _speedup(traversal_seconds, graphblas_seconds),
    }


def _compare_multi_source(
    traversal_query: Callable[[str], Result],
    graphblas_query: Callable[[Sequence[str]], Dict[str, Result]],
    profile_query: Callable[
        [Sequence[str]], Tuple[Dict[str, Result], Dict[str, Any]]
    ],
    source_ids: Sequence[str],
    repeats: int,
) -> Dict[str, Any]:
    traversal_seconds, traversal_results = _measure_multi_source(
        traversal_query, source_ids, repeats
    )
    graphblas_seconds, graphblas_batch_results = _measure_graphblas_batch(
        graphblas_query, source_ids, repeats
    )
    if traversal_results != graphblas_batch_results:
        raise RuntimeError(
            "GraphBLAS batch reachability disagrees with traversal baseline"
        )
    profiled_results, profile = profile_query(source_ids)
    if traversal_results != profiled_results:
        raise RuntimeError(
            "Profiled GraphBLAS batch reachability disagrees with traversal baseline"
        )

    return {
        "queries": len(source_ids),
        "traversal_batch_seconds": traversal_seconds,
        "graphblas_batch_seconds": graphblas_seconds,
        "traversal_seconds_per_query": traversal_seconds / len(source_ids),
        "graphblas_seconds_per_query": graphblas_seconds / len(source_ids),
        "query_only_speedup": _speedup(traversal_seconds, graphblas_seconds),
        "profile": profile,
    }


def _measure(
    query: Callable[[str], Set[str]], query_ids: Sequence[str], repeats: int
) -> Tuple[float, List[Set[str]]]:
    durations = []
    results = []
    for _ in range(repeats):
        started = time.perf_counter()
        current_results = [query(node_id) for node_id in query_ids]
        durations.append(time.perf_counter() - started)
        results = current_results
    return statistics.median(durations), results


def _measure_multi_source(
    query: Callable[[str], Result],
    source_ids: Sequence[str],
    repeats: int,
) -> Tuple[float, Dict[str, Result]]:
    durations = []
    results: Dict[str, Result] = {}
    for _ in range(repeats):
        started = time.perf_counter()
        current_results = {
            source_id: query(source_id) for source_id in source_ids
        }
        durations.append(time.perf_counter() - started)
        results = current_results
    return statistics.median(durations), results


def _measure_graphblas_batch(
    query: Callable[[Sequence[str]], Dict[str, Result]],
    source_ids: Sequence[str],
    repeats: int,
) -> Tuple[float, Dict[str, Result]]:
    durations = []
    results: Dict[str, Result] = {}
    for _ in range(repeats):
        started = time.perf_counter()
        current_results = query(source_ids)
        durations.append(time.perf_counter() - started)
        results = current_results
    return statistics.median(durations), results


def _speedup(
    baseline_seconds: float, matrix_seconds: float
) -> Optional[float]:
    if matrix_seconds <= 0:
        return None
    return baseline_seconds / matrix_seconds


def _require_positive_int(value: int, label: str) -> None:
    if not isinstance(value, int) or isinstance(value, bool):
        raise TypeError("{} must be an integer".format(label))
    if value < 1:
        raise ValueError("{} must be at least 1".format(label))
