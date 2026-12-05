import unittest

from blastradius import AccessGraph, Edge, Node, NodeKind, Relation


class AccessGraphModelTests(unittest.TestCase):
    def setUp(self):
        self.nodes = (
            Node("alice", NodeKind.USER, name="Alice"),
            Node("engineering", NodeKind.GROUP),
            Node("deploy-role", NodeKind.ROLE),
            Node("prod-db", NodeKind.RESOURCE, namespace="production"),
        )

    def test_builds_graph_and_preserves_matrix_index_order(self):
        graph = AccessGraph(
            nodes=self.nodes,
            edges=(
                Edge("alice", "engineering", Relation.MEMBER_OF),
                Edge("engineering", "deploy-role", Relation.BOUND_TO),
                Edge(
                    "deploy-role",
                    "prod-db",
                    Relation.GRANTS,
                    actions=frozenset({"read"}),
                ),
            ),
        )

        self.assertEqual(graph.node_index, {
            "alice": 0,
            "engineering": 1,
            "deploy-role": 2,
            "prod-db": 3,
        })
        self.assertEqual(len(graph.edges), 3)

    def test_rejects_duplicate_node_ids(self):
        with self.assertRaisesRegex(ValueError, "duplicate node id"):
            AccessGraph(
                nodes=(Node("alice", NodeKind.USER), Node("alice", NodeKind.GROUP)),
                edges=(),
            )

    def test_rejects_edges_with_missing_endpoints(self):
        with self.assertRaisesRegex(ValueError, "edge target does not exist"):
            AccessGraph(
                nodes=(Node("alice", NodeKind.USER),),
                edges=(Edge("alice", "missing", Relation.MEMBER_OF),),
            )

    def test_rejects_invalid_relationship_endpoint_kinds(self):
        with self.assertRaisesRegex(ValueError, "invalid endpoint kinds"):
            AccessGraph(
                nodes=(
                    Node("prod-db", NodeKind.RESOURCE),
                    Node("alice", NodeKind.USER),
                ),
                edges=(Edge("prod-db", "alice", Relation.MEMBER_OF),),
            )

    def test_grant_edges_require_actions(self):
        with self.assertRaisesRegex(ValueError, "must specify at least one action"):
            Edge("deploy-role", "prod-db", Relation.GRANTS)

    def test_only_grants_may_specify_actions(self):
        with self.assertRaisesRegex(ValueError, "only grant edges"):
            Edge(
                "alice",
                "engineering",
                Relation.MEMBER_OF,
                actions=frozenset({"read"}),
            )

    def test_rejects_duplicate_edges(self):
        edge = Edge("alice", "engineering", Relation.MEMBER_OF)
        with self.assertRaisesRegex(ValueError, "duplicate edge"):
            AccessGraph(nodes=self.nodes, edges=(edge, edge))


if __name__ == "__main__":
    unittest.main()
