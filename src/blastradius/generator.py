"""Deterministic synthetic permission-graph generation for benchmarks."""

import random
from typing import List, Optional, Set

from .model import AccessGraph, Edge, Node, NodeKind, Relation


def generate_synthetic_graph(
    user_count: int = 10000,
    group_count: int = 500,
    role_count: int = 500,
    resource_count: int = 1000,
    grants_per_role: int = 3,
    seed: int = 42,
    group_depth: Optional[int] = None,
    groups_per_user: int = 1,
    roles_per_group: int = 1,
) -> AccessGraph:
    """Create a deterministic permission graph with tunable topology."""
    for label, value in (
        ("user_count", user_count),
        ("group_count", group_count),
        ("role_count", role_count),
        ("resource_count", resource_count),
        ("grants_per_role", grants_per_role),
        ("groups_per_user", groups_per_user),
        ("roles_per_group", roles_per_group),
    ):
        _require_positive_int(value, label)
    if groups_per_user > group_count:
        raise ValueError("groups_per_user cannot exceed group_count")
    if roles_per_group > role_count:
        raise ValueError("roles_per_group cannot exceed role_count")
    if group_depth is not None:
        _require_positive_int(group_depth, "group_depth")
        if group_depth > group_count:
            raise ValueError("group_depth cannot exceed group_count")
    if not isinstance(seed, int) or isinstance(seed, bool):
        raise TypeError("seed must be an integer")

    users = ["user-{:06d}".format(index) for index in range(user_count)]
    groups = ["group-{:06d}".format(index) for index in range(group_count)]
    roles = ["role-{:06d}".format(index) for index in range(role_count)]
    resources = [
        "resource-{:06d}".format(index) for index in range(resource_count)
    ]

    nodes: List[Node] = []
    nodes.extend(Node(node_id, NodeKind.USER, name=node_id) for node_id in users)
    nodes.extend(Node(node_id, NodeKind.GROUP, name=node_id) for node_id in groups)
    nodes.extend(Node(node_id, NodeKind.ROLE, name=node_id) for node_id in roles)
    nodes.extend(
        Node(node_id, NodeKind.RESOURCE, name=node_id) for node_id in resources
    )

    edges: Set[Edge] = set()
    for index, user_id in enumerate(users):
        for offset in range(groups_per_user):
            group_index = (index * groups_per_user + offset) % group_count
            edges.add(
                Edge(
                    user_id,
                    groups[group_index],
                    Relation.MEMBER_OF,
                )
            )

    if group_depth is None:
        group_parents = {
            index: (index - 1) // 2 for index in range(1, group_count)
        }
    else:
        levels = [
            list(
                range(
                    level * group_count // group_depth,
                    (level + 1) * group_count // group_depth,
                )
            )
            for level in range(group_depth)
        ]
        group_parents = {}
        for level in range(1, group_depth):
            parents = levels[level - 1]
            for offset, index in enumerate(levels[level]):
                group_parents[index] = parents[offset % len(parents)]

    for index, group_id in enumerate(groups):
        if index in group_parents:
            parent_id = groups[group_parents[index]]
            edges.add(Edge(group_id, parent_id, Relation.MEMBER_OF))
        for offset in range(roles_per_group):
            role_index = (index * roles_per_group + offset) % role_count
            edges.add(
                Edge(
                    group_id,
                    roles[role_index],
                    Relation.BOUND_TO,
                )
            )

    rng = random.Random(seed)
    grants_per_role = min(grants_per_role, resource_count)
    for role_id in roles:
        for resource_id in rng.sample(resources, grants_per_role):
            edges.add(
                Edge(
                    role_id,
                    resource_id,
                    Relation.GRANTS,
                    actions=frozenset({"read"}),
                )
            )

    ordered_edges = tuple(
        sorted(
            edges,
            key=lambda edge: (
                edge.source,
                edge.target,
                edge.relation.value,
                tuple(sorted(edge.actions)),
            ),
        )
    )
    return AccessGraph(nodes=tuple(nodes), edges=ordered_edges)


def _require_positive_int(value: int, label: str) -> None:
    if not isinstance(value, int) or isinstance(value, bool):
        raise TypeError("{} must be an integer".format(label))
    if value < 1:
        raise ValueError("{} must be at least 1".format(label))
