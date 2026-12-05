# BlastRadius

BlastRadius is a local-first Python CLI for exploring effective permissions in
Kubernetes RBAC YAML. It compiles a directed permission graph and offers
ordinary breadth-first traversal and a sparse GraphBLAS engine for batched
reachability and resource-count queries.

The project is an educational prototype, not a cloud inventory scanner or a
production authorization engine. It does not contact a Kubernetes cluster,
AWS, or GitHub. Performance results are workload-specific; this README does
not claim a general 100x-1000x speedup.

## What it can do today

- Parse Kubernetes `Role`, `ClusterRole`, `RoleBinding`, and
  `ClusterRoleBinding` YAML.
- Find resource targets reachable from a principal, principals that can reach
  a target, and a shortest explanatory path.
- Filter grants by action (Kubernetes verb), including the `*` wildcard.
- Run locally against a YAML file or a directory of YAML files.
- Emit JSON, or write a self-contained offline SVG visualization in HTML.
- Benchmark traversal against GraphBLAS for one-source, batched, resource-only,
  and resource-count queries.

AWS IAM, GitHub organization data, live cluster inventory, explicit deny
semantics, and a web dashboard are not implemented.

## Install and try it

Python 3.9 or newer is required. Install the package and its test extra:

```bash
python -m pip install --upgrade pip setuptools
python -m pip install -e ".[test]"
```

Save this minimal Role and RoleBinding as `rbac.yaml`:

```yaml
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
---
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
```

Ask who Alice can reach, audit a resource, explain a path, and optionally export
an offline visualization:

```bash
blastradius user rbac.yaml alice --action get
blastradius audit rbac.yaml --target prod-db --action get
blastradius explain rbac.yaml --source alice --target prod-db --action get
blastradius user rbac.yaml alice --action get --export-html blast-radius.html
```

Use `--format json` for machine-readable output. `audit --fail-on-access`
returns exit status 1 when one or more principals can reach the target, making
it usable as a simple CI check.

The CLI accepts a single `.yaml`/`.yml` file or recursively reads YAML files
from a directory. Keep private snapshots and exports under `scratch/`, which
is ignored by Git. Do not commit credentials or real customer data.

## Kubernetes adapter scope and limitations

The parser models permissions declared by the supported RBAC resources; it does
not discover actual objects in the cluster. A rule for `secrets` with no
`resourceNames` therefore represents a permission target named `*`, not a list
of live Secret objects. A named target such as `prod-db` is represented
specifically when the rule provides `resourceNames`.

The adapter understands `apiGroups`, `resources`, `verbs`, and `resourceNames`.
It handles namespaced Roles and RoleBindings, cluster-scoped ClusterRoles and
ClusterRoleBindings, and User, Group, and ServiceAccount subjects. A
RoleBinding that refers to a ClusterRole is scoped to the RoleBinding's
namespace; a ClusterRoleBinding has cluster-wide scope.

Unsupported or unsafe-to-represent constructs fail explicitly. Current
examples include ClusterRole `aggregationRule`, `nonResourceURLs`, unsupported
rule fields, undefined role references, and `resourceNames` combined with
verbs such as `list`, `watch`, `create`, `deletecollection`, or `*`. This is
intentional: silently dropping policy semantics could produce a misleading
audit.

## Learn the math from first principles

The engine is easier to understand if you build the ideas in this order.

### 1. Model permissions as a directed graph

A graph has vertices and directed edges. BlastRadius uses vertices for users,
groups, service accounts, roles, and resources. Relationships are directed:

```text
alice -> engineering -> deploy-role -> prod-db
```

An edge from Alice to a group does not imply an edge back from the group to
Alice. The immutable, vendor-neutral graph model validates node IDs, endpoint
kinds, unique relationships, and action-bearing grant edges. See
[`model.py`](src/blastradius/model.py).

### 2. Turn the graph into an adjacency matrix

For `N` nodes, assign each node a stable integer index and make an `N x N`
matrix `A`:

```text
A[i, j] = True   if node i has a directed edge to node j
A[i, j] = False  otherwise
```

Rows are sources and columns are destinations. Since access is directed, `A`
is generally asymmetric. This adjacency matrix is compiled once for the
requested action; grant edges not matching the action or `*` are excluded.

### 3. Understand matrix products as path composition

In ordinary arithmetic, `A^2[i, j]` combines two-edge walks from `i` to `j`.
Higher powers represent longer walks. Adding powers can express transitive
reachability, but explicitly computing `A + A^2 + ...` can do unnecessary work
and path counts can grow quickly.

GraphBLAS keeps the same sparse matrix structure but lets us choose the
operators. BlastRadius uses the Boolean semiring:

- Multiplication is logical AND: both edges in a two-step connection must
  exist.
- Addition is logical OR: one or more paths is enough to mark a destination
  reachable.

For Boolean matrices, one expansion is:

```text
next_frontier = frontier * A
```

where each output is true if any active node has an edge to that destination.
This answers reachability, not the number of paths.

### 4. Use frontiers instead of eagerly computing powers

For a single source, start with a Boolean row vector `v` containing one true
entry at the source. Repeated `v * A` operations advance one hop at a time.
The engine tracks visited nodes and stops when an expansion finds nothing new.
The reverse query starts at a target and uses `A * v` to follow incoming edges.

The implementation applies a complemented structural mask for visited
source-node pairs:

```text
new_frontier = (frontier * A) masked by NOT visited
visited      = visited OR new_frontier
```

This prevents cycles from looping and keeps intermediate reachability inside
GraphBLAS instead of exporting coordinates to Python at every hop. Shortest
path explanations use breadth-first frontiers and parent links. A min-plus
semiring for distances is a useful concept, but is not implemented here.

### 5. Batch independent principals as matrix rows

For `Q` source principals, make a `Q x N` frontier matrix `F`. Each row has its
own source, so a sparse matrix-matrix product expands all queries together:

```text
F_next = F * A
```

The row is the query identity; the column is the reached graph node. This
preserves independent results while allowing SuiteSparse GraphBLAS to process
the operation in native code. Batching can reduce Python-call overhead, but
does not guarantee a speedup: the graph shape, output size, and conversion
costs matter.

### 6. Keep sparse data sparse

An `N x N` dense matrix stores `N^2` entries even when nearly all are false.
CSR (Compressed Sparse Row) and CSC (Compressed Sparse Column) are common
layouts that store nonzero values and index arrays instead:

- CSR is useful for row-oriented access.
- CSC is useful for column-oriented access.

BlastRadius constructs sparse GraphBLAS matrices from coordinates and lets
SuiteSparse choose its internal representation. The code does not promise a
particular CSR/CSC layout or manually convert matrices to those formats.

### 7. Reduce results at the right boundary

Different questions need different output shapes:

- `reachable_from_many()` returns all reachable node IDs.
- `reachable_resources_from_many()` slices the visited matrix to resource
  columns before converting IDs to Python sets.
- `count_resources_from_many()` casts that sparse slice to unsigned integers
  and sums each row in GraphBLAS, returning one count per source.

The count mode avoids constructing large Python sets of resource names. It
still traverses intermediate groups and roles because they may lead to those
resources.

## How the implementation evolved

The codebase is organized to keep correctness and optimization explainable:

| Area | Responsibility |
|---|---|
| [`model.py`](src/blastradius/model.py) | Canonical nodes, edges, relations, and validation |
| [`engine.py`](src/blastradius/engine.py) | Reusable BFS reference engine and resource counts |
| [`graphblas_engine.py`](src/blastradius/graphblas_engine.py) | Boolean sparse matrix, paths, batched reachability, filtered results |
| [`parsers/kubernetes.py`](src/blastradius/parsers/kubernetes.py) | Kubernetes RBAC YAML adapter |
| [`generator.py`](src/blastradius/generator.py) | Deterministic graph generator with tunable depth and fan-out |
| [`benchmark.py`](src/blastradius/benchmark.py) | Correctness-checked, phase-aware timings |
| [`cli.py`](src/blastradius/cli.py) | Typer/Rich commands and JSON/text output |
| [`html_export.py`](src/blastradius/html_export.py) | Offline, escaped SVG path export |

The optimization sequence and rationale:

1. **Canonical graph and validation.** Separate vendor parsing from graph
   operations so invalid nodes, edges, or action semantics are caught early.
2. **BFS correctness reference.** Keep a simple reusable traversal engine as
   the behavioral oracle. GraphBLAS results are compared against it.
3. **Action-filtered Boolean adjacency.** Compile only edges relevant to an
   action, then use `lor_land` for Boolean reachability instead of counting
   paths.
4. **GraphBLAS frontier traversal.** Use sparse vectors for single-source
   queries, then a sparse matrix with one row per source for batch queries.
5. **Visited masking.** Profiling showed Python coordinate conversion and
   visited-pair bookkeeping dominated matrix multiplication. Move the
   visited check into GraphBLAS using a complemented mask, update the visited
   matrix there, and export coordinates only after traversal ends.
6. **Resource-only output.** Slice to resource columns before Python
   materialization so callers asking for assets do not receive groups and
   roles.
7. **Count-only reduction.** Use a GraphBLAS row-wise integer sum for counts,
   with a BFS count implementation that avoids building a full result set.
   This keeps the benchmark's output shapes comparable.
8. **Workload controls.** Make batch size, graph size, nested group depth,
   groups per user, roles per group, and grants per role configurable. This
   makes it possible to measure the workloads that actually drive performance.

## Benchmarking and performance claims

Run a default benchmark:

```bash
blastradius benchmark --queries 10 --batch-size 1000 --repeats 3 --format json
```

Run all 10,000 principals against a deeper, higher-fan-out graph:

```bash
blastradius benchmark \
  --users 10000 --groups 500 --roles 500 --resources 1000 \
  --grants-per-role 5 --group-depth 12 \
  --groups-per-user 3 --roles-per-group 2 \
  --queries 10 --batch-size 10000 --repeats 3 --format json
```

The report checks result equality and separates query-only time from index
construction. Its count comparison is deliberately fair: BFS counts resources
during traversal without first creating a full reachable-node set, and
GraphBLAS returns the same `{principal: count}` result shape.

Representative count-only measurements from one run:

| Workload | Graph | Batch | BFS query | GraphBLAS query | Query-only | End-to-end |
|---|---:|---:|---:|---:|---:|---:|
| Default | 12k nodes / 12.5k edges | 1k | 5.71 ms | 3.60 ms | 1.59x | 1.15x |
| Default | 12k nodes / 12.5k edges | 10k | 57.37 ms | 17.39 ms | 3.30x | 1.51x |
| Larger, depth 8, 2 groups/user, 2 roles/group | 29k / 57.9k | 2k | 26.81 ms | 7.07 ms | 3.79x | 0.70x |
| Higher fan-out, depth 12, 3 groups/user, 2 roles/group | 7k / 19.0k | 1k | 25.63 ms | 8.01 ms | 3.20x | 1.06x |

Each measurement used the same deterministic graph and source batch, 10
single-source samples, three timing repeats, and the median duration. The
environment was macOS 26.6.2 on Apple M4, Python 3.9.6,
`python-graphblas` 2024.2.0, and SuiteSparse GraphBLAS 8.2.1. Timings are
machine- and workload-specific.

These results show a useful speedup for **count-only batched queries** on
selected workloads, not a universal advantage. String-set results remain
costlier to materialize, and index construction can erase query-time gains
when the graph is used for only one batch. No 100x-1000x claim is supported by
these measurements. Always report graph shape, batch size, output mode,
whether build time is included, and the BFS baseline used.

SuiteSparse GraphBLAS can use native threads. In this environment, changing
the thread count from 1 to 10 did not materially speed the earlier
Python-result-heavy workloads. More threads are not automatically faster;
measure the specific operation and machine before tuning the process-wide
`gb.ss.config["nthreads"]` setting.

## Development and tests

Run the complete test suite:

```bash
python -m unittest discover -s tests -v
```

Or, after installing the test extra:

```bash
pytest
```

The tests cover graph invariants, BFS paths, GraphBLAS parity, cycles,
action filtering, resource-only and count-only batches, parser scope,
benchmark correctness, CLI output, and HTML escaping.

## Roadmap and known limits

- Add adapters for other policy formats only with explicit, tested semantics.
- Resolve wildcard permissions against an optional cloud/resource inventory.
- Explore streaming or compact index outputs when callers need identities but
  Python string sets are too expensive.
- Benchmark repeated batches on a reused engine separately from one-shot CLI
  use; compilation amortization changes the end-to-end result.
- Add platform-specific thread sweeps only after profiling shows matrix
  operations, rather than result conversion, are the bottleneck.
- Keep performance claims tied to reproducible workloads and identical output
  requirements.

## License

BlastRadius is distributed under the Apache License, Version 2.0. See
[`LICENSE`](LICENSE).
