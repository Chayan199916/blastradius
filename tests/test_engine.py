import unittest

from blastradius import (
    AccessGraph,
    Edge,
    Node,
    NodeKind,
    Relation,
    TraversalEngine,
    paths_from,
    paths_to,
)


class ReachabilityTests(unittest.TestCase):
    def setUp(self):
        self.graph = AccessGraph(
            nodes=(
                Node("alice", NodeKind.USER),
                Node("engineering", NodeKind.GROUP),
                Node("deploy-role", NodeKind.ROLE),
                Node("prod-db", NodeKind.RESOURCE),
                Node("wildcard-resource", NodeKind.RESOURCE),
            ),
            edges=(
                Edge("alice", "engineering", Relation.MEMBER_OF),
                Edge("engineering", "deploy-role", Relation.BOUND_TO),
                Edge(
                    "deploy-role",
                    "prod-db",
                    Relation.GRANTS,
                    actions=frozenset({"read"}),
                ),
                Edge(
                    "deploy-role",
                    "wildcard-resource",
                    Relation.GRANTS,
                    actions=frozenset({"*"}),
                ),
            ),
        )

    def test_paths_from_returns_shortest_forward_paths(self):
        paths = paths_from(self.graph, "alice", "read")

        self.assertEqual(paths["engineering"], ("alice", "engineering"))
        self.assertEqual(
            paths["prod-db"],
            ("alice", "engineering", "deploy-role", "prod-db"),
        )
        self.assertNotIn("alice", paths)

    def test_paths_to_returns_paths_in_original_edge_direction(self):
        paths = paths_to(self.graph, "prod-db", "read")

        self.assertEqual(
            paths["alice"],
            ("alice", "engineering", "deploy-role", "prod-db"),
        )
        self.assertEqual(
            paths["deploy-role"],
            ("deploy-role", "prod-db"),
        )
        self.assertNotIn("prod-db", paths)

    def test_grants_are_filtered_by_action(self):
        paths = paths_from(self.graph, "alice", "write")

        self.assertIn("engineering", paths)
        self.assertIn("deploy-role", paths)
        self.assertNotIn("prod-db", paths)

    def test_universal_wildcard_grant_matches_requested_action(self):
        paths = paths_from(self.graph, "alice", "delete")

        self.assertIn("wildcard-resource", paths)
        self.assertNotIn("prod-db", paths)

    def test_resource_count_matches_filtered_reachability(self):
        engine = TraversalEngine(self.graph, "read")
        resources = {
            node.id for node in self.graph.nodes if node.kind is NodeKind.RESOURCE
        }

        self.assertEqual(
            engine.count_reachable_resources_from("alice"),
            len(engine.reachable_from("alice") & resources),
        )

    def test_breadth_first_search_chooses_shortest_path(self):
        graph = AccessGraph(
            nodes=self.graph.nodes,
            edges=self.graph.edges
            + (Edge("alice", "deploy-role", Relation.BOUND_TO),),
        )

        self.assertEqual(
            paths_from(graph, "alice", "read")["prod-db"],
            ("alice", "deploy-role", "prod-db"),
        )

    def test_cycles_do_not_cause_repeated_visits(self):
        graph = AccessGraph(
            nodes=(
                Node("alice", NodeKind.USER),
                Node("group-a", NodeKind.GROUP),
                Node("group-b", NodeKind.GROUP),
            ),
            edges=(
                Edge("alice", "group-a", Relation.MEMBER_OF),
                Edge("group-a", "group-b", Relation.MEMBER_OF),
                Edge("group-b", "group-a", Relation.MEMBER_OF),
            ),
        )

        paths = paths_from(graph, "alice", "read")

        self.assertEqual(paths["group-b"], ("alice", "group-a", "group-b"))
        self.assertEqual(len(paths), 2)

    def test_unknown_start_node_raises_key_error(self):
        with self.assertRaisesRegex(KeyError, "unknown node id"):
            paths_from(self.graph, "missing", "read")


if __name__ == "__main__":
    unittest.main()
