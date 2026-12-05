import json
import tempfile
import unittest
from pathlib import Path

from typer.testing import CliRunner

from blastradius.cli import app

_ROLE = """\
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata:
  name: secret-reader
  namespace: production
rules:
- apiGroups: [""]
  resources: ["secrets"]
  resourceNames: ["prod-db"]
  verbs: ["get"]
"""

_BINDING = """\
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata:
  name: alice-secret-reader
  namespace: production
subjects:
- kind: User
  name: alice
roleRef:
  apiGroup: rbac.authorization.k8s.io
  kind: Role
  name: secret-reader
"""


class CLITests(unittest.TestCase):
    def setUp(self):
        self.runner = CliRunner()
        self.temp_dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp_dir.cleanup)
        self.input_file = Path(self.temp_dir.name) / "rbac.yaml"
        self.input_file.write_text(_ROLE + "---\n" + _BINDING, encoding="utf-8")

    def test_user_emits_resource_paths_as_json(self):
        result = self.runner.invoke(
            app,
            [
                "user",
                str(self.input_file),
                "alice",
                "--action",
                "get",
                "--format",
                "json",
            ],
        )

        self.assertEqual(result.exit_code, 0, result.output)
        payload = json.loads(result.stdout)
        self.assertEqual(payload["command"], "user")
        self.assertEqual(payload["resources"][0]["resource"]["name"], "production/core/secrets/prod-db")
        self.assertEqual(
            [node["name"] for node in payload["resources"][0]["path"]],
            ["alice", "secret-reader", "production/core/secrets/prod-db"],
        )

    def test_audit_fail_on_access_returns_nonzero_after_json_output(self):
        result = self.runner.invoke(
            app,
            [
                "audit",
                str(self.input_file),
                "--target",
                "prod-db",
                "--action",
                "get",
                "--format",
                "json",
                "--fail-on-access",
            ],
        )

        self.assertEqual(result.exit_code, 1, result.output)
        payload = json.loads(result.stdout)
        self.assertTrue(payload["access_found"])
        self.assertEqual(payload["principals"][0]["principal"]["name"], "alice")

    def test_explain_returns_a_forward_path(self):
        result = self.runner.invoke(
            app,
            [
                "explain",
                str(self.input_file),
                "--source",
                "alice",
                "--target",
                "prod-db",
                "--action",
                "get",
                "--format",
                "json",
            ],
        )

        self.assertEqual(result.exit_code, 0, result.output)
        payload = json.loads(result.stdout)
        self.assertTrue(payload["reachable"])
        self.assertEqual(
            [node["name"] for node in payload["path"]],
            ["alice", "secret-reader", "production/core/secrets/prod-db"],
        )

    def test_directory_input_can_split_roles_and_bindings_across_files(self):
        role_file = Path(self.temp_dir.name) / "role.yaml"
        binding_file = Path(self.temp_dir.name) / "binding.yml"
        role_file.write_text(_ROLE, encoding="utf-8")
        binding_file.write_text(_BINDING, encoding="utf-8")
        self.input_file.unlink()

        result = self.runner.invoke(
            app,
            ["user", self.temp_dir.name, "alice", "--format", "json"],
        )

        self.assertEqual(result.exit_code, 0, result.output)
        self.assertEqual(len(json.loads(result.stdout)["resources"]), 1)

    def test_ambiguous_resource_name_requires_qualified_selector(self):
        second_role = _ROLE.replace("production", "staging").replace(
            "secret-reader", "staging-reader"
        )
        second_binding = _BINDING.replace("production", "staging").replace(
            "secret-reader", "staging-reader"
        )
        self.input_file.write_text(
            _ROLE + "---\n" + _BINDING + "---\n" + second_role + "---\n" + second_binding,
            encoding="utf-8",
        )

        result = self.runner.invoke(
            app,
            ["audit", str(self.input_file), "--target", "prod-db"],
        )

        self.assertEqual(result.exit_code, 2)
        self.assertIn("ambiguous", result.output)

    def test_invalid_format_is_reported(self):
        result = self.runner.invoke(
            app,
            [
                "user",
                str(self.input_file),
                "alice",
                "--format",
                "xml",
            ],
        )

        self.assertEqual(result.exit_code, 2)
        self.assertIn("format must be either", result.output)

    def test_benchmark_command_emits_correctness_checked_json(self):
        result = self.runner.invoke(
            app,
            [
                "benchmark",
                "--users",
                "8",
                "--groups",
                "3",
                "--roles",
                "2",
                "--resources",
                "5",
                "--group-depth",
                "2",
                "--groups-per-user",
                "2",
                "--roles-per-group",
                "2",
                "--queries",
                "2",
                "--batch-size",
                "3",
                "--repeats",
                "1",
                "--format",
                "json",
            ],
        )

        self.assertEqual(result.exit_code, 0, result.output)
        payload = json.loads(result.stdout)
        self.assertEqual(payload["correctness"], "matched")
        self.assertEqual(payload["dataset"]["nodes"], 18)
        self.assertEqual(payload["dataset"]["group_depth"], 2)
        self.assertEqual(payload["dataset"]["groups_per_user"], 2)
        self.assertEqual(payload["dataset"]["roles_per_group"], 2)
        self.assertEqual(payload["batched_source_count"], 3)
        self.assertEqual(payload["batched_resources_forward"]["queries"], 3)
        self.assertEqual(payload["batched_resource_counts_forward"]["queries"], 3)

    def test_export_html_is_standalone_and_escapes_input_names(self):
        malicious_binding = _BINDING.replace("alice", "alice<script>")
        self.input_file.write_text(
            _ROLE + "---\n" + malicious_binding,
            encoding="utf-8",
        )
        html_path = Path(self.temp_dir.name) / "blast-radius.html"

        result = self.runner.invoke(
            app,
            [
                "user",
                str(self.input_file),
                "alice<script>",
                "--export-html",
                str(html_path),
                "--format",
                "json",
            ],
        )

        self.assertEqual(result.exit_code, 0, result.output)
        document = html_path.read_text(encoding="utf-8")
        self.assertIn("<svg", document)
        self.assertIn("alice&lt;script&gt;", document)
        self.assertNotIn("<script>", document)
        self.assertNotIn("https://", document)


if __name__ == "__main__":
    unittest.main()
