import unittest

from blastradius import (
    AccessGraph,
    Edge,
    GraphBLASEngine,
    Node,
    NodeKind,
    Relation,
    TraversalEngine,
    paths_from,
    paths_to,
)


class GraphBLASEngineTests(unittest.TestCase):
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

    def test_matrix_reachability_matches_forward_bfs(self):
        engine = GraphBLASEngine(self.graph, "read")

        self.assertEqual(
            engine.reachable_from("alice"),
            set(paths_from(self.graph, "alice", "read")),
        )
        self.assertIn("prod-db", engine.reachable_from("alice"))

    def test_reverse_matrix_reachability_matches_reverse_bfs(self):
        engine = GraphBLASEngine(self.graph, "read")

        self.assertEqual(
            engine.reachable_to("prod-db"),
            set(paths_to(self.graph, "prod-db", "read")),
        )
        self.assertIn("alice", engine.reachable_to("prod-db"))

    def test_action_filter_and_wildcard_match_bfs(self):
        engine = GraphBLASEngine(self.graph, "delete")

        self.assertEqual(
            engine.reachable_from("alice"),
            set(paths_from(self.graph, "alice", "delete")),
        )
        self.assertIn("wildcard-resource", engine.reachable_from("alice"))
        self.assertNotIn("prod-db", engine.reachable_from("alice"))
        self.assertEqual(
            engine.reachable_from_many(["alice"])["alice"],
            TraversalEngine(self.graph, "delete").reachable_from("alice"),
        )

    def test_matrix_deduplicates_parallel_relationships(self):
        graph = AccessGraph(
            nodes=(
                Node("alice", NodeKind.USER),
                Node("deploy-role", NodeKind.ROLE),
            ),
            edges=(
                Edge("alice", "deploy-role", Relation.ASSUMES),
                Edge("alice", "deploy-role", Relation.BOUND_TO),
            ),
        )
        engine = GraphBLASEngine(graph, "read")

        self.assertEqual(engine.matrix.nvals, 1)
        self.assertEqual(engine.reachable_from("alice"), {"deploy-role"})

    def test_empty_adjacency_matrix_is_supported(self):
        graph = AccessGraph(nodes=(Node("alice", NodeKind.USER),), edges=())
        engine = GraphBLASEngine(graph, "read")

        self.assertEqual(engine.matrix.nvals, 0)
        self.assertEqual(engine.reachable_from("alice"), set())
        self.assertEqual(engine.reachable_from_many(["alice"]), {"alice": set()})
        self.assertEqual(
            engine.reachable_resources_from_many(["alice"]),
            {"alice": set()},
        )
        self.assertEqual(engine.count_resources_from_many(["alice"]), {"alice": 0})

    def test_cycles_terminate_and_match_bfs(self):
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
        engine = GraphBLASEngine(graph, "read")

        self.assertEqual(
            engine.reachable_from("alice"),
            set(paths_from(graph, "alice", "read")),
        )
        traversal = TraversalEngine(graph, "read")
        self.assertEqual(
            engine.reachable_from_many(["alice", "group-a"]),
            {
                source_id: traversal.reachable_from(source_id)
                for source_id in ("alice", "group-a")
            },
        )

    def test_multi_source_queries_match_independent_bfs_queries(self):
        engine = GraphBLASEngine(self.graph, "read")
        traversal = TraversalEngine(self.graph, "read")
        source_ids = ["alice", "engineering"]
        expected = {
            source_id: traversal.reachable_from(source_id)
            for source_id in source_ids
        }

        results = engine.reachable_from_many(source_ids)

        self.assertEqual(results, expected)
        self.assertIn("engineering", results["alice"])
        self.assertNotIn("engineering", results["engineering"])

    def test_multi_source_resource_queries_match_filtered_bfs(self):
        engine = GraphBLASEngine(self.graph, "read")
        traversal = TraversalEngine(self.graph, "read")
        source_ids = ["alice", "engineering"]
        resource_ids = {"prod-db", "wildcard-resource"}

        results = engine.reachable_resources_from_many(source_ids)

        self.assertEqual(
            results,
            {
                source_id: traversal.reachable_from(source_id) & resource_ids
                for source_id in source_ids
            },
        )
        self.assertEqual(
            engine.count_resources_from_many(source_ids),
            {source_id: len(resources) for source_id, resources in results.items()},
        )

    def test_multi_source_query_rejects_duplicate_sources(self):
        engine = GraphBLASEngine(self.graph, "read")

        with self.assertRaisesRegex(ValueError, "must not contain duplicates"):
            engine.reachable_from_many(["alice", "alice"])

    def test_multi_source_query_supports_empty_source_batch(self):
        engine = GraphBLASEngine(self.graph, "read")

        self.assertEqual(engine.reachable_from_many([]), {})

    def test_multi_source_query_rejects_non_id_values(self):
        engine = GraphBLASEngine(self.graph, "read")

        with self.assertRaisesRegex(TypeError, "node id must be a string"):
            engine.reachable_from_many([["alice"]])

    def test_unknown_node_raises_key_error(self):
        engine = GraphBLASEngine(self.graph, "read")

        with self.assertRaisesRegex(KeyError, "unknown node id"):
            engine.reachable_to("missing")

    def test_invalid_node_id_is_rejected(self):
        engine = GraphBLASEngine(self.graph, "read")

        with self.assertRaisesRegex(ValueError, "node id must be non-empty"):
            engine.reachable_from(" ")

    def test_invalid_action_is_rejected(self):
        with self.assertRaisesRegex(ValueError, "action must be non-empty"):
            GraphBLASEngine(self.graph, "")


if __name__ == "__main__":
    unittest.main()
