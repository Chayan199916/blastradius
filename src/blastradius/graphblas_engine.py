"""Sparse GraphBLAS implementation of action-aware reachability."""

import time
from typing import Any, Dict, Optional, Sequence, Set, Tuple

import graphblas as gb

from .model import AccessGraph, NodeKind, Relation


class GraphBLASEngine:
    """Compile one action-filtered graph for repeated reachability queries."""

    def __init__(self, graph: AccessGraph, action: str) -> None:
        if not isinstance(graph, AccessGraph):
            raise TypeError("graph must be an AccessGraph")
        _validate_action(action)

        self._node_ids = tuple(node.id for node in graph.nodes)
        self._node_index = graph.node_index
        self._resource_indices = tuple(
            index
            for index, node in enumerate(graph.nodes)
            if node.kind is NodeKind.RESOURCE
        )
        self._action = action
        self._forward_adjacency, self._reverse_adjacency = self._build_adjacencies(graph)
        self._matrix = self._compile_matrix()

    @property
    def matrix(self) -> gb.Matrix:
        """Return the compiled boolean adjacency matrix."""
        return self._matrix

    def reachable_from(self, source_id: str) -> Set[str]:
        """Return nodes reachable from source_id through matching edges."""
        return self._reachable(source_id, reverse=False)

    def reachable_to(self, target_id: str) -> Set[str]:
        """Return nodes that can reach target_id through matching edges."""
        return self._reachable(target_id, reverse=True)

    def paths_from(self, source_id: str) -> Dict[str, Tuple[str, ...]]:
        """Return shortest forward paths using GraphBLAS frontier expansion."""
        return self._search_paths(source_id, reverse=False)

    def paths_to(self, target_id: str) -> Dict[str, Tuple[str, ...]]:
        """Return forward-oriented paths to a target using reverse expansion."""
        return self._search_paths(target_id, reverse=True)

    def reachable_from_many(
        self, source_ids: Sequence[str]
    ) -> Dict[str, Set[str]]:
        """Expand many independent source frontiers with sparse matrix products."""
        results, _ = self._reachable_from_many(
            source_ids, profile=False, result_indices=None
        )
        return results

    def reachable_resources_from_many(
        self, source_ids: Sequence[str]
    ) -> Dict[str, Set[str]]:
        """Return only reachable resource nodes for each source."""
        results, _ = self._reachable_from_many(
            source_ids, profile=False, result_indices=self._resource_indices
        )
        return results

    def count_resources_from_many(self, source_ids: Sequence[str]) -> Dict[str, int]:
        """Return the number of reachable resources per source."""
        results, _ = self._reachable_from_many(
            source_ids,
            profile=False,
            result_indices=self._resource_indices,
            counts_only=True,
        )
        return results

    def profile_reachable_from_many(
        self, source_ids: Sequence[str]
    ) -> Tuple[Dict[str, Set[str]], Dict[str, Any]]:
        """Return batched reachability and timings for its main processing phases."""
        return self._reachable_from_many(
            source_ids, profile=True, result_indices=None
        )

    def profile_reachable_resources_from_many(
        self, source_ids: Sequence[str]
    ) -> Tuple[Dict[str, Set[str]], Dict[str, Any]]:
        """Return resource-only reachability and its phase timings."""
        return self._reachable_from_many(
            source_ids, profile=True, result_indices=self._resource_indices
        )

    def profile_resource_counts_from_many(
        self, source_ids: Sequence[str]
    ) -> Tuple[Dict[str, int], Dict[str, Any]]:
        """Return resource counts and timings without materializing resource IDs."""
        return self._reachable_from_many(
            source_ids,
            profile=True,
            result_indices=self._resource_indices,
            counts_only=True,
        )

    def _reachable_from_many(
        self,
        source_ids: Sequence[str],
        profile: bool,
        result_indices: Optional[Sequence[int]],
        counts_only: bool = False,
    ) -> Tuple[Dict[str, Any], Dict[str, Any]]:
        started = time.perf_counter() if profile else None
        phase_seconds = (
            {
                "input_validation_seconds": 0.0,
                "frontier_construction_seconds": 0.0,
                "matrix_multiply_seconds": 0.0,
                "visited_update_seconds": 0.0,
                "coordinate_extraction_seconds": 0.0,
                "result_reduction_seconds": 0.0,
                "result_materialization_seconds": 0.0,
            }
            if profile
            else {}
        )

        validation_started = time.perf_counter() if profile else None
        if isinstance(source_ids, (str, bytes)):
            raise TypeError("source_ids must be a sequence of node IDs")
        try:
            ordered_sources = tuple(source_ids)
        except TypeError as error:
            raise TypeError("source_ids must be a sequence of node IDs") from error

        source_indices = []
        seen_sources = set()
        for source_id in ordered_sources:
            source_index = self._lookup_node_index(source_id)
            if source_id in seen_sources:
                raise ValueError("source_ids must not contain duplicates")
            seen_sources.add(source_id)
            source_indices.append(source_index)
        if profile:
            phase_seconds["input_validation_seconds"] = (
                time.perf_counter() - validation_started
            )
        if not source_indices:
            if profile:
                phase_seconds.update(
                    {
                        "matrix_multiply_count": 0,
                        "visited_pair_count": 0,
                        "result_pair_count": 0,
                        "profiled_total_seconds": time.perf_counter() - started,
                    }
                )
            return {}, phase_seconds

        phase_started = time.perf_counter() if profile else None
        row_indices = list(range(len(source_indices)))
        frontier = gb.Matrix.from_coo(
            row_indices,
            source_indices,
            [True] * len(source_indices),
            nrows=len(source_indices),
            ncols=len(self._node_ids),
            dtype=gb.dtypes.BOOL,
        )
        visited = frontier.dup()
        if profile:
            phase_seconds["frontier_construction_seconds"] += (
                time.perf_counter() - phase_started
            )

        matrix_multiply_count = 0
        while True:
            phase_started = time.perf_counter() if profile else None
            expanded = frontier.mxm(self._matrix, gb.semiring.lor_land).new(
                mask=~visited.S
            )
            if profile:
                phase_seconds["matrix_multiply_seconds"] += (
                    time.perf_counter() - phase_started
                )
            matrix_multiply_count += 1
            if expanded.nvals == 0:
                break

            phase_started = time.perf_counter() if profile else None
            visited |= expanded
            if profile:
                phase_seconds["visited_update_seconds"] += (
                    time.perf_counter() - phase_started
                )
            frontier = expanded

        phase_started = time.perf_counter() if profile else None
        if counts_only:
            if result_indices:
                result_matrix = visited[:, list(result_indices)].new()
                reduced = result_matrix.dup(
                    dtype=gb.dtypes.UINT64
                ).reduce_rowwise(gb.monoid.plus).new()
            else:
                reduced = None
            if profile:
                phase_seconds["result_reduction_seconds"] = (
                    time.perf_counter() - phase_started
                )
            phase_started = time.perf_counter() if profile else None
            if reduced is None:
                rows, counts = (), ()
            else:
                rows, counts = reduced.to_coo()
            if profile:
                phase_seconds["coordinate_extraction_seconds"] = (
                    time.perf_counter() - phase_started
                )

            phase_started = time.perf_counter() if profile else None
            results = {source_id: 0 for source_id in ordered_sources}
            for row, count in zip(rows, counts):
                results[ordered_sources[int(row)]] = int(count)
            if profile:
                phase_seconds["result_materialization_seconds"] = (
                    time.perf_counter() - phase_started
                )
        elif result_indices is None:
            result_matrix = visited
            output_node_indices = None
            rows, columns, _ = result_matrix.to_coo()
            if profile:
                phase_seconds["coordinate_extraction_seconds"] = (
                    time.perf_counter() - phase_started
                )
            phase_started = time.perf_counter() if profile else None
            results = {source_id: set() for source_id in ordered_sources}
            for row, column in zip(rows, columns):
                row = int(row)
                column = int(column)
                if column != source_indices[row]:
                    results[ordered_sources[row]].add(self._node_ids[column])
            if profile:
                phase_seconds["result_materialization_seconds"] = (
                    time.perf_counter() - phase_started
                )
        elif result_indices:
            result_matrix = visited[:, list(result_indices)].new()
            output_node_indices = result_indices
            rows, columns, _ = result_matrix.to_coo()
            if profile:
                phase_seconds["coordinate_extraction_seconds"] = (
                    time.perf_counter() - phase_started
                )
            phase_started = time.perf_counter() if profile else None
            results = {source_id: set() for source_id in ordered_sources}
            for row, column in zip(rows, columns):
                row = int(row)
                column = int(column)
                node_index = output_node_indices[column]
                if node_index != source_indices[row]:
                    results[ordered_sources[row]].add(self._node_ids[node_index])
            if profile:
                phase_seconds["result_materialization_seconds"] = (
                    time.perf_counter() - phase_started
                )
        else:
            results = {source_id: set() for source_id in ordered_sources}
            phase_seconds["coordinate_extraction_seconds"] = 0.0
            phase_seconds["result_materialization_seconds"] = 0.0
        if profile:
            phase_seconds.update(
                {
                    "matrix_multiply_count": matrix_multiply_count,
                    "visited_pair_count": visited.nvals,
                    "result_pair_count": sum(
                        results.values()
                        if counts_only
                        else (len(reachable) for reachable in results.values())
                    ),
                    "profiled_total_seconds": time.perf_counter() - started,
                }
            )
        return results, phase_seconds

    def _build_adjacencies(
        self, graph: AccessGraph
    ) -> Tuple[Dict[int, Tuple[int, ...]], Dict[int, Tuple[int, ...]]]:
        forward = {index: set() for index in range(len(self._node_ids))}
        reverse = {index: set() for index in range(len(self._node_ids))}
        for edge in graph.edges:
            if edge.relation is Relation.GRANTS:
                if self._action not in edge.actions and "*" not in edge.actions:
                    continue
            source = self._node_index[edge.source]
            target = self._node_index[edge.target]
            forward[source].add(target)
            reverse[target].add(source)
        return (
            {
                index: tuple(sorted(neighbors, key=self._node_ids.__getitem__))
                for index, neighbors in forward.items()
            },
            {
                index: tuple(sorted(neighbors, key=self._node_ids.__getitem__))
                for index, neighbors in reverse.items()
            },
        )

    def _compile_matrix(self) -> gb.Matrix:
        ordered_coordinates = tuple(
            (source, target)
            for source, neighbors in self._forward_adjacency.items()
            for target in neighbors
        )
        rows = [row for row, _ in ordered_coordinates]
        columns = [column for _, column in ordered_coordinates]
        values = [True] * len(ordered_coordinates)
        size = len(self._node_ids)
        return gb.Matrix.from_coo(
            rows,
            columns,
            values,
            nrows=size,
            ncols=size,
            dtype=gb.dtypes.BOOL,
        )

    def _search_paths(self, node_id: str, reverse: bool) -> Dict[str, Tuple[str, ...]]:
        start_index, parents = self._search_parents(node_id, reverse)
        paths = {}
        for reached_index in parents:
            if reached_index == start_index:
                continue
            path_indices = []
            current_index = reached_index
            while current_index is not None:
                path_indices.append(current_index)
                current_index = parents[current_index]
            path_indices.reverse()
            if reverse:
                path_indices.reverse()
            paths[self._node_ids[reached_index]] = tuple(
                self._node_ids[index] for index in path_indices
            )
        return paths

    def _reachable(self, node_id: str, reverse: bool) -> Set[str]:
        start_index, parents = self._search_parents(node_id, reverse)
        return {
            self._node_ids[index]
            for index in parents
            if index != start_index
        }

    def _search_parents(
        self, node_id: str, reverse: bool
    ) -> Tuple[int, Dict[int, Optional[int]]]:
        start_index = self._lookup_node_index(node_id)
        size = len(self._node_ids)
        frontier_indices = [start_index]
        parents: Dict[int, Optional[int]] = {start_index: None}
        adjacency = self._reverse_adjacency if reverse else self._forward_adjacency

        while frontier_indices:
            frontier = gb.Vector.from_coo(
                frontier_indices, [True] * len(frontier_indices), size=size,
                dtype=gb.dtypes.BOOL
            )
            if reverse:
                expanded = self._matrix.mxv(frontier, gb.semiring.lor_land)
            else:
                expanded = frontier.vxm(self._matrix, gb.semiring.lor_land)

            indices, _ = expanded.to_coo()
            next_indices = sorted(
                {int(index) for index in indices if int(index) not in parents},
                key=self._node_ids.__getitem__,
            )
            if not next_indices:
                break

            next_set = set(next_indices)
            for source_index in frontier_indices:
                for target_index in adjacency[source_index]:
                    if target_index in next_set and target_index not in parents:
                        parents[target_index] = source_index

            if any(index not in parents for index in next_indices):
                raise RuntimeError("GraphBLAS frontier could not be traced to an edge")
            frontier_indices = next_indices

        return start_index, parents

    def _lookup_node_index(self, node_id: str) -> int:
        if not isinstance(node_id, str):
            raise TypeError("node id must be a string")
        if not node_id or node_id.strip() != node_id:
            raise ValueError("node id must be non-empty and have no surrounding whitespace")
        try:
            return self._node_index[node_id]
        except KeyError as error:
            raise KeyError("unknown node id: {!r}".format(node_id)) from error


def _validate_action(action: str) -> None:
    if not isinstance(action, str):
        raise TypeError("action must be a string")
    if not action or action.strip() != action:
        raise ValueError("action must be non-empty and have no surrounding whitespace")
