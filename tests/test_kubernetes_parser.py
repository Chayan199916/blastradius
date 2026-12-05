import unittest

from blastradius import (
    GraphBLASEngine,
    KubernetesRBACError,
    NodeKind,
    kubernetes_resource_id,
    parse_kubernetes_rbac,
    paths_from,
)


class KubernetesRBACParserTests(unittest.TestCase):
    def test_parses_namespaced_role_and_all_subject_kinds(self):
        graph = parse_kubernetes_rbac(
            """
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata:
  name: pod-reader
  namespace: dev
rules:
- apiGroups: [""]
  resources: ["pods"]
  verbs: ["get", "list"]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata:
  name: pod-readers
  namespace: dev
subjects:
- kind: User
  name: alice
- kind: Group
  name: developers
- kind: ServiceAccount
  name: deployer
  namespace: dev
roleRef:
  apiGroup: rbac.authorization.k8s.io
  kind: Role
  name: pod-reader
"""
        )

        resource_id = kubernetes_resource_id("dev", "", "pods")
        for kind, name in (
            (NodeKind.USER, "alice"),
            (NodeKind.GROUP, "developers"),
            (NodeKind.SERVICE_ACCOUNT, "deployer"),
        ):
            subject = next(
                node for node in graph.nodes
                if node.kind is kind and node.name == name
            )
            self.assertIn(resource_id, paths_from(graph, subject.id, "get"))
            self.assertIn(resource_id, paths_from(graph, subject.id, "list"))
            self.assertNotIn(resource_id, paths_from(graph, subject.id, "delete"))
            self.assertIn(
                resource_id, GraphBLASEngine(graph, "get").reachable_from(subject.id)
            )

    def test_rolebinding_scopes_clusterrole_permissions_to_its_namespace(self):
        graph = parse_kubernetes_rbac(
            """
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: pod-reader
rules:
- apiGroups: [""]
  resources: ["pods"]
  verbs: ["get"]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata:
  name: alice-reader
  namespace: dev
subjects:
- kind: User
  name: alice
roleRef:
  apiGroup: rbac.authorization.k8s.io
  kind: ClusterRole
  name: pod-reader
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata:
  name: bob-reader
  namespace: test
subjects:
- kind: User
  name: bob
roleRef:
  apiGroup: rbac.authorization.k8s.io
  kind: ClusterRole
  name: pod-reader
"""
        )
        alice = next(node for node in graph.nodes if node.name == "alice")
        bob = next(node for node in graph.nodes if node.name == "bob")
        dev_pods = kubernetes_resource_id("dev", "", "pods")
        test_pods = kubernetes_resource_id("test", "", "pods")

        alice_reach = paths_from(graph, alice.id, "get")
        bob_reach = paths_from(graph, bob.id, "get")
        self.assertIn(dev_pods, alice_reach)
        self.assertNotIn(test_pods, alice_reach)
        self.assertIn(test_pods, bob_reach)
        self.assertNotIn(dev_pods, bob_reach)

    def test_clusterrolebinding_uses_clusterwide_scope_and_named_targets(self):
        graph = parse_kubernetes_rbac(
            """
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: database-reader
rules:
- apiGroups: [""]
  resources: ["secrets"]
  resourceNames: ["prod-db"]
  verbs: ["get"]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata:
  name: database-auditors
subjects:
- kind: User
  name: alice
roleRef:
  apiGroup: rbac.authorization.k8s.io
  kind: ClusterRole
  name: database-reader
"""
        )
        alice = next(node for node in graph.nodes if node.name == "alice")
        target = kubernetes_resource_id("*", "", "secrets", "prod-db")

        self.assertIn(target, paths_from(graph, alice.id, "get"))

    def test_unrelated_objects_and_list_documents_are_supported(self):
        graph = parse_kubernetes_rbac(
            """
apiVersion: v1
kind: List
items:
- apiVersion: v1
  kind: ConfigMap
  metadata:
    name: ignored
- apiVersion: rbac.authorization.k8s.io/v1
  kind: Role
  metadata:
    name: empty
    namespace: dev
  rules: []
"""
        )

        self.assertEqual(len(graph.nodes), 0)
        self.assertEqual(len(graph.edges), 0)

    def test_missing_role_reference_is_reported(self):
        with self.assertRaisesRegex(KubernetesRBACError, "undefined Role"):
            parse_kubernetes_rbac(
                """
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata:
  name: missing-role
  namespace: dev
roleRef:
  apiGroup: rbac.authorization.k8s.io
  kind: Role
  name: absent
"""
            )

    def test_unsupported_policy_constructs_fail_explicitly(self):
        with self.assertRaisesRegex(KubernetesRBACError, "nonResourceURLs"):
            parse_kubernetes_rbac(
                """
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: url-reader
rules:
- nonResourceURLs: ["/healthz"]
  verbs: ["get"]
"""
            )

        with self.assertRaisesRegex(KubernetesRBACError, "aggregationRule"):
            parse_kubernetes_rbac(
                """
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: aggregated
aggregationRule: {}
rules: []
"""
            )

        with self.assertRaisesRegex(KubernetesRBACError, "resourceNames"):
            parse_kubernetes_rbac(
                """
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata:
  name: named-pod-reader
  namespace: dev
rules:
- apiGroups: [""]
  resources: ["pods"]
  resourceNames: ["app"]
  verbs: ["list"]
"""
            )

    def test_clusterrolebinding_serviceaccount_requires_namespace(self):
        with self.assertRaisesRegex(KubernetesRBACError, "must specify namespace"):
            parse_kubernetes_rbac(
                """
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: pod-reader
rules: []
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata:
  name: service-reader
subjects:
- kind: ServiceAccount
  name: deployer
roleRef:
  apiGroup: rbac.authorization.k8s.io
  kind: ClusterRole
  name: pod-reader
"""
            )

    def test_invalid_yaml_is_reported(self):
        with self.assertRaisesRegex(KubernetesRBACError, "invalid YAML"):
            parse_kubernetes_rbac("kind: Role\nmetadata: [")


if __name__ == "__main__":
    unittest.main()
