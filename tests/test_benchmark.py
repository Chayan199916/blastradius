import unittest

from blastradius.benchmark import run_benchmark
from blastradius.engine import TraversalEngine
from blastradius.generator import generate_synthetic_graph
from blastradius.model import Relation


class SyntheticBenchmarkTests(unittest.TestCase):
    def test_generator_is_deterministic_for_same_seed(self):
        first = generate_synthetic_graph(
            user_count=12,
            group_count=4,
            role_count=3,
            resource_count=7,
            grants_per_role=2,
            seed=19,
        )
        second = generate_synthetic_graph(
            user_count=12,
            group_count=4,
            role_count=3,
            resource_count=7,
            grants_per_role=2,
            seed=19,
        )

        self.assertEqual(first, second)
        self.assertEqual(len(first.nodes), 26)

    def test_generator_controls_depth_and_relationship_fanout(self):
        graph = generate_synthetic_graph(
            user_count=8,
            group_count=4,
            role_count=3,
            resource_count=4,
            grants_per_role=1,
            group_depth=4,
            groups_per_user=2,
            roles_per_group=2,
            seed=19,
        )
        relation_counts = {
            relation: sum(edge.relation is relation for edge in graph.edges)
            for relation in Relation
        }

        self.assertEqual(relation_counts[Relation.MEMBER_OF], 8 * 2 + 3)
        self.assertEqual(relation_counts[Relation.BOUND_TO], 4 * 2)
        self.assertEqual(relation_counts[Relation.GRANTS], 3)
        reached_groups = TraversalEngine(graph, "read").reachable_from("user-000001")
        expected_groups = {
            "group-000000",
            "group-000001",
            "group-000002",
            "group-000003",
        }
        self.assertTrue(expected_groups.issubset(reached_groups))

    def test_generator_rejects_impossible_group_topology(self):
        with self.assertRaisesRegex(ValueError, "group_depth"):
            generate_synthetic_graph(group_count=3, group_depth=4)

    def test_benchmark_checks_both_engines_and_reports_build_costs(self):
        report = run_benchmark(
            user_count=8,
            group_count=3,
            role_count=2,
            resource_count=5,
            grants_per_role=2,
            query_count=2,
            batch_size=4,
            repeats=1,
            seed=7,
            group_depth=3,
            groups_per_user=2,
            roles_per_group=2,
        )

        self.assertEqual(report["correctness"], "matched")
        self.assertEqual(
            report["queries_per_direction"],
            {"forward": 2, "reverse": 2},
        )
        self.assertEqual(report["batched_source_count"], 4)
        self.assertEqual(report["dataset"]["group_depth"], 3)
        self.assertEqual(report["dataset"]["groups_per_user"], 2)
        self.assertEqual(report["dataset"]["roles_per_group"], 2)
        self.assertEqual(report["batched_forward"]["queries"], 4)
        self.assertEqual(report["batched_resources_forward"]["queries"], 4)
        self.assertEqual(report["batched_resource_counts_forward"]["queries"], 4)
        self.assertLessEqual(
            report["batched_resources_forward"]["profile"]["result_pair_count"],
            report["batched_forward"]["profile"]["result_pair_count"],
        )
        self.assertEqual(
            report["batched_resource_counts_forward"]["profile"]["result_pair_count"],
            report["batched_resources_forward"]["profile"]["result_pair_count"],
        )
        profile = report["batched_forward"]["profile"]
        self.assertGreaterEqual(profile["matrix_multiply_count"], 1)
        self.assertGreaterEqual(profile["result_pair_count"], 0)
        self.assertGreaterEqual(profile["profiled_total_seconds"], 0)
        self.assertGreaterEqual(profile["matrix_multiply_seconds"], 0)
        self.assertGreaterEqual(profile["visited_update_seconds"], 0)
        self.assertIn("traversal", report["index_build_seconds"])
        self.assertIn("graphblas", report["index_build_seconds"])
        self.assertGreaterEqual(report["forward"]["traversal_batch_seconds"], 0)
        self.assertGreaterEqual(report["reverse"]["graphblas_batch_seconds"], 0)

    def test_benchmark_rejects_non_positive_query_count(self):
        with self.assertRaisesRegex(ValueError, "query_count"):
            run_benchmark(
                user_count=2,
                group_count=1,
                role_count=1,
                resource_count=1,
                query_count=0,
            )

    def test_benchmark_rejects_non_positive_batch_size(self):
        with self.assertRaisesRegex(ValueError, "batch_size"):
            run_benchmark(
                user_count=2,
                group_count=1,
                role_count=1,
                resource_count=1,
                batch_size=0,
            )


if __name__ == "__main__":
    unittest.main()
