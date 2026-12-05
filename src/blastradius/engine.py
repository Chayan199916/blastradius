"""Baseline graph traversal for action-aware reachability queries."""

from collections import deque
from typing import Dict, List, Set, Tuple

from .model import AccessGraph, NodeKind, Relation

Path = Tuple[str, ...]
Paths = Dict[str, Path]


def paths_from(graph: AccessGraph, source_id: str, action: str) -> Paths:
    """Return shortest paths from a node to every reachable node.

    The source is not included in the results. Grant edges are traversable
    when they include the requested action or the universal ``*`` action.
    Other relationship edges are treated as action-independent.
    """
    return TraversalEngine(graph, action).paths_from(source_id)


def paths_to(graph: AccessGraph, target_id: str, action: str) -> Paths:
    """Return forward-oriented shortest paths from reachable nodes to a target.

    The target is not included in the results. The returned mapping includes
    every reachable ancestor, including intermediate groups and roles.
    """
    return TraversalEngine(graph, action).paths_to(target_id)


class TraversalEngine:
    """Reusable breadth-first traversal index for one graph and action."""

    def __init__(self, graph: AccessGraph, action: str) -> None:
        _validate_graph_action(graph, action)
        self._node_ids = {node.id for node in graph.nodes}
        self._resource_ids = {
            node.id for node in graph.nodes if node.kind is NodeKind.RESOURCE
        }
        self._forward_adjacency = _build_adjacency(graph, action, reverse=False)
        self._reverse_adjacency = _build_adjacency(graph, action, reverse=True)

    def paths_from(self, source_id: str) -> Paths:
        _validate_node_id(self._node_ids, source_id)
        return _breadth_first_paths(self._forward_adjacency, source_id)

    def paths_to(self, target_id: str) -> Paths:
        _validate_node_id(self._node_ids, target_id)
        reverse_paths = _breadth_first_paths(self._reverse_adjacency, target_id)
        return {
            source_id: tuple(reversed(path))
            for source_id, path in reverse_paths.items()
        }

    def reachable_from(self, source_id: str) -> Set[str]:
        _validate_node_id(self._node_ids, source_id)
        return _breadth_first_reachable(self._forward_adjacency, source_id)

    def reachable_to(self, target_id: str) -> Set[str]:
        _validate_node_id(self._node_ids, target_id)
        return _breadth_first_reachable(self._reverse_adjacency, target_id)

    def count_reachable_resources_from(self, source_id: str) -> int:
        """Count reachable resources without building a full result set."""
        _validate_node_id(self._node_ids, source_id)
        return _breadth_first_resource_count(
            self._forward_adjacency, source_id, self._resource_ids
        )


def _validate_graph_action(graph: AccessGraph, action: str) -> None:
    if not isinstance(graph, AccessGraph):
        raise TypeError("graph must be an AccessGraph")
    if not isinstance(action, str):
        raise TypeError("action must be a string")
    if not action or action.strip() != action:
        raise ValueError("action must be non-empty and have no surrounding whitespace")


def _validate_node_id(node_ids: Set[str], node_id: str) -> None:
    if not isinstance(node_id, str):
        raise TypeError("node id must be a string")
    if not node_id or node_id.strip() != node_id:
        raise ValueError("node id must be non-empty and have no surrounding whitespace")
    if node_id not in node_ids:
        raise KeyError("unknown node id: {!r}".format(node_id))


def _build_adjacency(
    graph: AccessGraph, action: str, reverse: bool
) -> Dict[str, List[str]]:
    adjacency = {node.id: [] for node in graph.nodes}
    for edge in graph.edges:
        if edge.relation is Relation.GRANTS:
            if action not in edge.actions and "*" not in edge.actions:
                continue
        if reverse:
            adjacency[edge.target].append(edge.source)
        else:
            adjacency[edge.source].append(edge.target)

    for neighbors in adjacency.values():
        neighbors.sort()
    return adjacency


def _breadth_first_paths(adjacency: Dict[str, List[str]], start_id: str) -> Paths:
    paths: Paths = {start_id: (start_id,)}
    queue = deque([start_id])

    while queue:
        current_id = queue.popleft()
        for neighbor_id in adjacency[current_id]:
            if neighbor_id in paths:
                continue
            paths[neighbor_id] = paths[current_id] + (neighbor_id,)
            queue.append(neighbor_id)

    del paths[start_id]
    return paths


def _breadth_first_reachable(
    adjacency: Dict[str, List[str]], start_id: str
) -> Set[str]:
    visited = {start_id}
    queue = deque([start_id])

    while queue:
        current_id = queue.popleft()
        for neighbor_id in adjacency[current_id]:
            if neighbor_id in visited:
                continue
            visited.add(neighbor_id)
            queue.append(neighbor_id)

    visited.remove(start_id)
    return visited


def _breadth_first_resource_count(
    adjacency: Dict[str, List[str]], start_id: str, resource_ids: Set[str]
) -> int:
    visited = {start_id}
    queue = deque([start_id])
    resource_count = 0

    while queue:
        current_id = queue.popleft()
        for neighbor_id in adjacency[current_id]:
            if neighbor_id in visited:
                continue
            visited.add(neighbor_id)
            if neighbor_id in resource_ids:
                resource_count += 1
            queue.append(neighbor_id)

    return resource_count
