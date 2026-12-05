"""Canonical, vendor-neutral graph model used by BlastRadius."""

from dataclasses import dataclass
from enum import Enum
from typing import Dict, FrozenSet, Optional, Tuple


class NodeKind(str, Enum):
    USER = "user"
    GROUP = "group"
    SERVICE_ACCOUNT = "service_account"
    ROLE = "role"
    RESOURCE = "resource"


class Relation(str, Enum):
    MEMBER_OF = "member_of"
    ASSUMES = "assumes"
    BOUND_TO = "bound_to"
    GRANTS = "grants"


@dataclass(frozen=True)
class Node:
    id: str
    kind: NodeKind
    name: Optional[str] = None
    namespace: Optional[str] = None

    def __post_init__(self) -> None:
        _require_non_empty_string(self.id, "node id")
        _require_optional_string(self.name, "node name")
        _require_optional_string(self.namespace, "node namespace")
        if not isinstance(self.kind, NodeKind):
            raise TypeError("node kind must be a NodeKind")


@dataclass(frozen=True)
class Edge:
    source: str
    target: str
    relation: Relation
    actions: FrozenSet[str] = frozenset()

    def __post_init__(self) -> None:
        _require_non_empty_string(self.source, "edge source")
        _require_non_empty_string(self.target, "edge target")
        if not isinstance(self.relation, Relation):
            raise TypeError("edge relation must be a Relation")
        if isinstance(self.actions, str):
            raise TypeError("edge actions must be a collection of action strings")
        try:
            actions = frozenset(self.actions)
        except TypeError as error:
            raise TypeError("edge actions must be a collection of action strings") from error
        for action in actions:
            _require_non_empty_string(action, "edge action")
        object.__setattr__(self, "actions", actions)

        if self.relation is Relation.GRANTS and not actions:
            raise ValueError("grant edges must specify at least one action")
        if self.relation is not Relation.GRANTS and actions:
            raise ValueError("only grant edges may specify actions")


@dataclass(frozen=True)
class AccessGraph:
    nodes: Tuple[Node, ...]
    edges: Tuple[Edge, ...]

    def __post_init__(self) -> None:
        nodes = tuple(self.nodes)
        edges = tuple(self.edges)
        object.__setattr__(self, "nodes", nodes)
        object.__setattr__(self, "edges", edges)

        nodes_by_id: Dict[str, Node] = {}
        for node in nodes:
            if not isinstance(node, Node):
                raise TypeError("graph nodes must be Node instances")
            if node.id in nodes_by_id:
                raise ValueError("duplicate node id: {!r}".format(node.id))
            nodes_by_id[node.id] = node

        seen_edges = set()
        for edge in edges:
            if not isinstance(edge, Edge):
                raise TypeError("graph edges must be Edge instances")
            if edge.source not in nodes_by_id:
                raise ValueError("edge source does not exist: {!r}".format(edge.source))
            if edge.target not in nodes_by_id:
                raise ValueError("edge target does not exist: {!r}".format(edge.target))
            if edge in seen_edges:
                raise ValueError("duplicate edge: {!r}".format(edge))
            seen_edges.add(edge)
            self._validate_endpoint_kinds(edge, nodes_by_id)

    @property
    def node_index(self) -> Dict[str, int]:
        """Return the stable id-to-matrix-index mapping for this graph."""
        return {node.id: index for index, node in enumerate(self.nodes)}

    @staticmethod
    def _validate_endpoint_kinds(edge: Edge, nodes_by_id: Dict[str, Node]) -> None:
        source_kind = nodes_by_id[edge.source].kind
        target_kind = nodes_by_id[edge.target].kind
        principal_kinds = {
            NodeKind.USER,
            NodeKind.GROUP,
            NodeKind.SERVICE_ACCOUNT,
        }

        if edge.relation is Relation.MEMBER_OF:
            valid = source_kind in principal_kinds and target_kind is NodeKind.GROUP
        elif edge.relation is Relation.ASSUMES:
            valid = source_kind in {
                NodeKind.USER,
                NodeKind.SERVICE_ACCOUNT,
                NodeKind.ROLE,
            } and target_kind is NodeKind.ROLE
        elif edge.relation is Relation.BOUND_TO:
            valid = source_kind in principal_kinds and target_kind is NodeKind.ROLE
        else:
            valid = source_kind in {
                NodeKind.USER,
                NodeKind.GROUP,
                NodeKind.SERVICE_ACCOUNT,
                NodeKind.ROLE,
            } and target_kind is NodeKind.RESOURCE

        if not valid:
            raise ValueError(
                "invalid endpoint kinds for {} edge: {} -> {}".format(
                    edge.relation.value, source_kind.value, target_kind.value
                )
            )


def _require_non_empty_string(value: str, label: str) -> None:
    if not isinstance(value, str):
        raise TypeError("{} must be a string".format(label))
    if not value or value.strip() != value:
        raise ValueError("{} must be non-empty and have no surrounding whitespace".format(label))


def _require_optional_string(value: Optional[str], label: str) -> None:
    if value is not None:
        _require_non_empty_string(value, label)
