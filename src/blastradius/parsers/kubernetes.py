"""Parser for Kubernetes RBAC YAML manifests."""

import json
from dataclasses import dataclass
from typing import Any, Dict, FrozenSet, Iterable, List, Mapping, Optional, Set, Tuple

import yaml

from ..model import AccessGraph, Edge, Node, NodeKind, Relation

_RBAC_API_VERSION = "rbac.authorization.k8s.io/v1"
_SUBJECT_KINDS = {
    "User": NodeKind.USER,
    "Group": NodeKind.GROUP,
    "ServiceAccount": NodeKind.SERVICE_ACCOUNT,
}


class KubernetesRBACError(ValueError):
    """Raised when an RBAC manifest is invalid or cannot be represented."""


@dataclass(frozen=True)
class _Rule:
    api_groups: Tuple[str, ...]
    resources: Tuple[str, ...]
    verbs: FrozenSet[str]
    resource_names: Tuple[str, ...]


@dataclass(frozen=True)
class _RoleDefinition:
    kind: str
    name: str
    namespace: Optional[str]
    rules: Tuple[_Rule, ...]


@dataclass(frozen=True)
class _Binding:
    kind: str
    name: str
    namespace: Optional[str]
    role_kind: str
    role_name: str
    subjects: Tuple[Mapping[str, Any], ...]


def parse_kubernetes_rbac(yaml_text: str) -> AccessGraph:
    """Parse Role and ClusterRole bindings into a canonical access graph.

    Resource nodes represent RBAC permission targets, not discovered cluster
    objects. A namespace of ``*`` represents cluster-wide binding scope.
    """
    if not isinstance(yaml_text, str):
        raise TypeError("YAML input must be a string")

    try:
        documents = list(yaml.safe_load_all(yaml_text))
    except yaml.YAMLError as error:
        raise KubernetesRBACError("invalid YAML: {}".format(error)) from error

    roles: Dict[Tuple[str, Optional[str], str], _RoleDefinition] = {}
    bindings: List[_Binding] = []
    for document in _flatten_documents(documents):
        kind = document.get("kind")
        if kind not in {"Role", "ClusterRole", "RoleBinding", "ClusterRoleBinding"}:
            continue
        if document.get("apiVersion") != _RBAC_API_VERSION:
            raise KubernetesRBACError(
                "{} must use apiVersion {}".format(kind, _RBAC_API_VERSION)
            )

        name, namespace = _metadata(document, kind)
        if kind in {"Role", "ClusterRole"}:
            role = _parse_role(document, kind, name, namespace)
            key = (role.kind, role.namespace, role.name)
            if key in roles:
                raise KubernetesRBACError(
                    "duplicate {} definition {!r}".format(kind, name)
                )
            roles[key] = role
        else:
            bindings.append(_parse_binding(document, kind, name, namespace))

    nodes: Dict[str, Node] = {}
    edges: Set[Edge] = set()
    for binding in bindings:
        _add_binding(binding, roles, nodes, edges)

    ordered_nodes = tuple(nodes[node_id] for node_id in sorted(nodes))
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
    return AccessGraph(nodes=ordered_nodes, edges=ordered_edges)


def kubernetes_resource_id(
    scope: str, api_group: str, resource: str, name: str = "*"
) -> str:
    """Build the canonical ID for a Kubernetes RBAC permission target.

    Use a namespace as ``scope`` for namespaced bindings and ``*`` for
    ClusterRoleBindings. Empty ``api_group`` denotes Kubernetes core resources.
    """
    _require_string(scope, "resource scope")
    _require_string(api_group, "API group", allow_empty=True)
    _require_string(resource, "resource")
    _require_string(name, "resource name")
    return _qualified_id("resource", scope, api_group, resource, name)


def _flatten_documents(documents: Iterable[Any]) -> Iterable[Mapping[str, Any]]:
    for document in documents:
        if document is None:
            continue
        if not isinstance(document, Mapping):
            raise KubernetesRBACError("each YAML document must be a mapping")
        if document.get("kind") == "List":
            items = document.get("items")
            if not isinstance(items, list):
                raise KubernetesRBACError("Kubernetes List must contain an items list")
            for item in _flatten_documents(items):
                yield item
        else:
            yield document


def _metadata(document: Mapping[str, Any], kind: str) -> Tuple[str, Optional[str]]:
    metadata = document.get("metadata")
    if not isinstance(metadata, Mapping):
        raise KubernetesRBACError("{} must contain metadata".format(kind))

    name = metadata.get("name")
    _require_string(name, "{} metadata.name".format(kind))
    namespace = metadata.get("namespace")
    namespaced = kind in {"Role", "RoleBinding"}
    if namespaced:
        _require_string(namespace, "{} metadata.namespace".format(kind))
    elif namespace is not None:
        raise KubernetesRBACError(
            "{} is cluster-scoped and must not specify metadata.namespace".format(kind)
        )
    return name, namespace


def _parse_role(
    document: Mapping[str, Any],
    kind: str,
    name: str,
    namespace: Optional[str],
) -> _RoleDefinition:
    if kind == "ClusterRole" and "aggregationRule" in document:
        raise KubernetesRBACError(
            "ClusterRole aggregationRule is unsupported; provide a resolved role"
        )

    raw_rules = document.get("rules", [])
    if not isinstance(raw_rules, list):
        raise KubernetesRBACError("{} rules must be a list".format(kind))
    rules = tuple(_parse_rule(rule, kind, name) for rule in raw_rules)
    return _RoleDefinition(kind, name, namespace, rules)


def _parse_rule(raw_rule: Any, role_kind: str, role_name: str) -> _Rule:
    label = "{} {!r} rule".format(role_kind, role_name)
    if not isinstance(raw_rule, Mapping):
        raise KubernetesRBACError("{} must be a mapping".format(label))
    non_resource_urls = raw_rule.get("nonResourceURLs", [])
    if not isinstance(non_resource_urls, list):
        raise KubernetesRBACError("{} nonResourceURLs must be a list".format(label))
    if non_resource_urls:
        raise KubernetesRBACError(
            "{} uses nonResourceURLs, which this graph model does not support".format(
                label
            )
        )
    supported_fields = {
        "apiGroups",
        "resources",
        "verbs",
        "resourceNames",
        "nonResourceURLs",
    }
    unsupported_fields = set(raw_rule) - supported_fields
    if unsupported_fields:
        raise KubernetesRBACError(
            "{} contains unsupported fields: {}".format(
                label, ", ".join(sorted(unsupported_fields))
            )
        )

    api_groups = _string_list(
        raw_rule.get("apiGroups"), label + " apiGroups", allow_empty_items=True
    )
    resources = _string_list(raw_rule.get("resources"), label + " resources")
    verbs = frozenset(_string_list(raw_rule.get("verbs"), label + " verbs"))
    resource_names = tuple(
        _string_list(
            raw_rule.get("resourceNames", []),
            label + " resourceNames",
            allow_empty_list=True,
        )
    )
    if resource_names and verbs.intersection(
        {"*", "create", "deletecollection", "list", "watch"}
    ):
        raise KubernetesRBACError(
            "{} combines resourceNames with verbs whose restrictions this graph "
            "cannot represent safely".format(label)
        )

    return _Rule(api_groups, resources, verbs, resource_names)


def _parse_binding(
    document: Mapping[str, Any],
    kind: str,
    name: str,
    namespace: Optional[str],
) -> _Binding:
    role_ref = document.get("roleRef")
    if not isinstance(role_ref, Mapping):
        raise KubernetesRBACError("{} must contain roleRef".format(kind))
    if role_ref.get("apiGroup") != "rbac.authorization.k8s.io":
        raise KubernetesRBACError(
            "{} roleRef.apiGroup must be rbac.authorization.k8s.io".format(kind)
        )

    role_kind = role_ref.get("kind")
    allowed_role_kinds = {"ClusterRole"} if kind == "ClusterRoleBinding" else {
        "Role",
        "ClusterRole",
    }
    if role_kind not in allowed_role_kinds:
        raise KubernetesRBACError(
            "{} cannot refer to role kind {!r}".format(kind, role_kind)
        )
    role_name = role_ref.get("name")
    _require_string(role_name, "{} roleRef.name".format(kind))

    raw_subjects = document.get("subjects", [])
    if not isinstance(raw_subjects, list):
        raise KubernetesRBACError("{} subjects must be a list".format(kind))
    subjects = tuple(_parse_subject(subject, kind, name) for subject in raw_subjects)
    return _Binding(kind, name, namespace, role_kind, role_name, subjects)


def _parse_subject(subject: Any, binding_kind: str, binding_name: str) -> Mapping[str, Any]:
    label = "{} {!r} subject".format(binding_kind, binding_name)
    if not isinstance(subject, Mapping):
        raise KubernetesRBACError("{} must be a mapping".format(label))
    kind = subject.get("kind")
    if kind not in _SUBJECT_KINDS:
        raise KubernetesRBACError("{} has unsupported kind {!r}".format(label, kind))
    name = subject.get("name")
    _require_string(name, label + " name")

    api_group = subject.get("apiGroup")
    if kind in {"User", "Group"} and api_group not in (
        None,
        "rbac.authorization.k8s.io",
    ):
        raise KubernetesRBACError(
            "{} apiGroup must be rbac.authorization.k8s.io".format(label)
        )
    if kind == "ServiceAccount" and api_group not in (None, ""):
        raise KubernetesRBACError("{} ServiceAccount apiGroup must be empty".format(label))

    namespace = subject.get("namespace")
    if namespace is not None:
        _require_string(namespace, label + " namespace")
    return {"kind": kind, "name": name, "namespace": namespace}


def _add_binding(
    binding: _Binding,
    roles: Mapping[Tuple[str, Optional[str], str], _RoleDefinition],
    nodes: Dict[str, Node],
    edges: Set[Edge],
) -> None:
    if binding.kind == "ClusterRoleBinding":
        role_key = ("ClusterRole", None, binding.role_name)
        scope = "*"
        role_id = _qualified_id("clusterrole", binding.role_name)
    elif binding.role_kind == "Role":
        role_key = ("Role", binding.namespace, binding.role_name)
        scope = binding.namespace
        role_id = _qualified_id("role", binding.namespace, binding.role_name)
    else:
        role_key = ("ClusterRole", None, binding.role_name)
        scope = binding.namespace
        role_id = _qualified_id(
            "scoped-clusterrole", binding.namespace, binding.role_name
        )

    role = roles.get(role_key)
    if role is None:
        raise KubernetesRBACError(
            "{} {!r} refers to undefined {} {!r}".format(
                binding.kind, binding.name, binding.role_kind, binding.role_name
            )
        )

    role_namespace = scope if role.kind == "ClusterRole" and scope != "*" else role.namespace
    _add_node(
        nodes,
        Node(
            id=role_id,
            kind=NodeKind.ROLE,
            name=role.name,
            namespace=role_namespace,
        ),
    )

    for subject in binding.subjects:
        subject_node = _subject_node(subject, binding.namespace)
        _add_node(nodes, subject_node)
        edges.add(Edge(subject_node.id, role_id, Relation.BOUND_TO))

    for rule in role.rules:
        resource_names = rule.resource_names or ("*",)
        for api_group in rule.api_groups:
            for resource in rule.resources:
                for resource_name in resource_names:
                    resource_id = kubernetes_resource_id(
                        scope, api_group, resource, resource_name
                    )
                    display_group = api_group or "core"
                    _add_node(
                        nodes,
                        Node(
                            id=resource_id,
                            kind=NodeKind.RESOURCE,
                            name="{}/{}/{}/{}".format(
                                scope, display_group, resource, resource_name
                            ),
                            namespace=scope,
                        ),
                    )
                    edges.add(
                        Edge(
                            role_id,
                            resource_id,
                            Relation.GRANTS,
                            actions=rule.verbs,
                        )
                    )


def _subject_node(
    subject: Mapping[str, Any], binding_namespace: Optional[str]
) -> Node:
    kind = subject["kind"]
    name = subject["name"]
    namespace = subject["namespace"]
    node_kind = _SUBJECT_KINDS[kind]

    if kind == "ServiceAccount":
        namespace = namespace or binding_namespace
        if namespace is None:
            raise KubernetesRBACError(
                "ServiceAccount subject {!r} in a ClusterRoleBinding must specify "
                "namespace".format(name)
            )
        node_id = _qualified_id("serviceaccount", namespace, name)
    elif kind == "User":
        namespace = None
        node_id = _qualified_id("user", name)
    else:
        namespace = None
        node_id = _qualified_id("group", name)

    return Node(id=node_id, kind=node_kind, name=name, namespace=namespace)


def _add_node(nodes: Dict[str, Node], node: Node) -> None:
    existing = nodes.get(node.id)
    if existing is not None and existing != node:
        raise KubernetesRBACError(
            "conflicting Kubernetes nodes share id {!r}".format(node.id)
        )
    nodes[node.id] = node


def _string_list(
    value: Any,
    label: str,
    allow_empty_items: bool = False,
    allow_empty_list: bool = False,
) -> List[str]:
    if not isinstance(value, list):
        raise KubernetesRBACError("{} must be a list".format(label))
    if not value and not allow_empty_list:
        raise KubernetesRBACError("{} must not be empty".format(label))

    result = []
    for item in value:
        _require_string(item, label + " item", allow_empty=allow_empty_items)
        result.append(item)
    return result


def _require_string(value: Any, label: str, allow_empty: bool = False) -> None:
    if not isinstance(value, str):
        raise KubernetesRBACError("{} must be a string".format(label))
    if value.strip() != value or (not value and not allow_empty):
        raise KubernetesRBACError("{} must be non-empty and trimmed".format(label))


def _qualified_id(kind: str, *parts: str) -> str:
    return "k8s:" + json.dumps(
        [kind] + list(parts), ensure_ascii=False, separators=(",", ":")
    )
