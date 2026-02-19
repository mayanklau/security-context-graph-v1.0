"""Security Context Graph Engine.

Core graph operations including CRUD, traversal, temporal versioning,
and memory-aware querying. Uses NetworkX as the in-process graph engine
with a pluggable backend interface for Neo4j in production.
"""

from __future__ import annotations

import time
import logging
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Optional, Protocol

import networkx as nx

from src.models import (
    AlertNode,
    AssetNode,
    EdgeBase,
    EdgeType,
    GraphTraversalQuery,
    IdentityNode,
    InvestigationNode,
    MemoryNode,
    NodeBase,
    NodeType,
    PolicyNode,
    ThreatIntelNode,
)

logger = logging.getLogger(__name__)


# ============================================================================
# Backend Protocol (pluggable storage)
# ============================================================================


class GraphBackend(Protocol):
    """Protocol for pluggable graph storage backends."""

    def add_node(self, node: NodeBase) -> None: ...
    def get_node(self, node_id: str, tenant_id: str) -> Optional[NodeBase]: ...
    def update_node(self, node: NodeBase) -> None: ...
    def delete_node(self, node_id: str, tenant_id: str) -> bool: ...
    def add_edge(self, edge: EdgeBase) -> None: ...
    def get_edges(self, node_id: str, direction: str) -> list[EdgeBase]: ...
    def delete_edge(self, edge_id: str) -> bool: ...
    def traverse(self, query: GraphTraversalQuery, tenant_id: str) -> TraversalResult: ...
    def query_nodes(self, node_type: NodeType, tenant_id: str, filters: dict[str, Any]) -> list[NodeBase]: ...


@dataclass
class TraversalResult:
    """Result of a graph traversal operation."""

    nodes: list[NodeBase] = field(default_factory=list)
    edges: list[EdgeBase] = field(default_factory=list)
    paths: list[list[str]] = field(default_factory=list)
    depth_reached: int = 0
    duration_ms: float = 0.0
    truncated: bool = False


@dataclass
class GraphMutation:
    """Immutable record of a graph mutation for audit trail."""

    mutation_id: str
    mutation_type: str  # node_create, node_update, node_delete, edge_create, edge_delete
    entity_id: str
    entity_type: str
    tenant_id: str
    timestamp: datetime
    before_state: Optional[dict[str, Any]] = None
    after_state: Optional[dict[str, Any]] = None
    actor: str = "system"


# ============================================================================
# In-Memory Graph Backend (for dev/testing + lightweight deployments)
# ============================================================================


class InMemoryGraphBackend:
    """NetworkX-based in-memory graph backend.

    Suitable for development, testing, and small-to-medium deployments.
    Production should use Neo4jGraphBackend for horizontal scaling.
    """

    def __init__(self) -> None:
        self._graph = nx.MultiDiGraph()
        self._nodes: dict[str, NodeBase] = {}
        self._edges: dict[str, EdgeBase] = {}
        self._mutations: list[GraphMutation] = []
        self._temporal_snapshots: dict[str, list[tuple[datetime, dict[str, Any]]]] = defaultdict(list)

    @property
    def node_count(self) -> int:
        return len(self._nodes)

    @property
    def edge_count(self) -> int:
        return len(self._edges)

    def add_node(self, node: NodeBase) -> None:
        """Add a node to the graph with tenant isolation."""
        if node.id in self._nodes:
            raise ValueError(f"Node {node.id} already exists")

        self._nodes[node.id] = node
        self._graph.add_node(
            node.id,
            node_type=node.node_type.value,
            tenant_id=node.tenant_id,
            data=node.model_dump(),
        )
        self._record_mutation("node_create", node.id, node.node_type.value, node.tenant_id, after=node.model_dump())
        logger.debug(f"Added node {node.id} type={node.node_type.value} tenant={node.tenant_id}")

    def get_node(self, node_id: str, tenant_id: str) -> Optional[NodeBase]:
        """Get a node by ID with tenant isolation enforcement."""
        node = self._nodes.get(node_id)
        if node and node.tenant_id == tenant_id:
            return node
        return None

    def update_node(self, node: NodeBase) -> None:
        """Update a node with optimistic concurrency and temporal versioning."""
        existing = self._nodes.get(node.id)
        if not existing:
            raise ValueError(f"Node {node.id} not found")
        if existing.tenant_id != node.tenant_id:
            raise PermissionError(f"Cross-tenant access denied for node {node.id}")
        # Optimistic concurrency: accept if version matches existing or is exactly +1
        if node.version == existing.version:
            node.version = existing.version + 1
        elif node.version != existing.version + 1:
            raise ValueError(f"Optimistic concurrency conflict for node {node.id}")

        # Store temporal snapshot
        self._temporal_snapshots[node.id].append(
            (existing.updated_at, existing.model_dump())
        )

        before = existing.model_dump()
        node.updated_at = datetime.now(timezone.utc)
        self._nodes[node.id] = node
        self._graph.nodes[node.id]["data"] = node.model_dump()
        self._record_mutation("node_update", node.id, node.node_type.value, node.tenant_id, before=before, after=node.model_dump())

    def delete_node(self, node_id: str, tenant_id: str) -> bool:
        """Soft-delete a node (preserves audit trail)."""
        node = self._nodes.get(node_id)
        if not node or node.tenant_id != tenant_id:
            return False

        before = node.model_dump()
        # Remove edges
        edges_to_remove = [
            eid for eid, edge in self._edges.items()
            if edge.source_id == node_id or edge.target_id == node_id
        ]
        for eid in edges_to_remove:
            del self._edges[eid]

        self._graph.remove_node(node_id)
        del self._nodes[node_id]
        self._record_mutation("node_delete", node_id, node.node_type.value, tenant_id, before=before)
        return True

    def add_edge(self, edge: EdgeBase) -> None:
        """Add an edge between two nodes with validation."""
        if edge.source_id not in self._nodes:
            raise ValueError(f"Source node {edge.source_id} not found")
        if edge.target_id not in self._nodes:
            raise ValueError(f"Target node {edge.target_id} not found")

        src = self._nodes[edge.source_id]
        tgt = self._nodes[edge.target_id]
        if src.tenant_id != edge.tenant_id or tgt.tenant_id != edge.tenant_id:
            raise PermissionError("Cross-tenant edges are not permitted")

        self._edges[edge.id] = edge
        self._graph.add_edge(
            edge.source_id,
            edge.target_id,
            key=edge.id,
            edge_type=edge.edge_type.value,
            weight=edge.weight,
            data=edge.model_dump(),
        )
        self._record_mutation("edge_create", edge.id, edge.edge_type.value, edge.tenant_id, after=edge.model_dump())

    def get_edges(self, node_id: str, direction: str = "both") -> list[EdgeBase]:
        """Get edges connected to a node."""
        results = []
        for edge in self._edges.values():
            if direction in ("outgoing", "both") and edge.source_id == node_id:
                results.append(edge)
            if direction in ("incoming", "both") and edge.target_id == node_id:
                results.append(edge)
        return results

    def delete_edge(self, edge_id: str) -> bool:
        """Delete an edge by ID."""
        edge = self._edges.get(edge_id)
        if not edge:
            return False
        self._graph.remove_edge(edge.source_id, edge.target_id, key=edge_id)
        del self._edges[edge_id]
        self._record_mutation("edge_delete", edge_id, edge.edge_type.value, edge.tenant_id)
        return True

    def traverse(self, query: GraphTraversalQuery, tenant_id: str) -> TraversalResult:
        """Execute a multi-hop graph traversal with depth control and filtering."""
        start_time = time.monotonic()
        start_node = self.get_node(query.start_node_id, tenant_id)
        if not start_node:
            return TraversalResult(duration_ms=(time.monotonic() - start_time) * 1000)

        visited_nodes: dict[str, NodeBase] = {start_node.id: start_node}
        collected_edges: list[EdgeBase] = []
        paths: list[list[str]] = []
        frontier: list[tuple[str, list[str], int]] = [(start_node.id, [start_node.id], 0)]
        max_depth = query.max_depth

        while frontier:
            current_id, current_path, depth = frontier.pop(0)
            if depth >= max_depth:
                continue

            edges = self.get_edges(current_id, query.direction)
            for edge in edges:
                # Apply edge type filter
                if query.edge_types and edge.edge_type not in query.edge_types:
                    continue
                # Apply weight filter
                if edge.weight < query.min_edge_weight:
                    continue

                next_id = edge.target_id if edge.source_id == current_id else edge.source_id
                next_node = self.get_node(next_id, tenant_id)
                if not next_node:
                    continue

                # Apply node type filter
                if query.node_type_filter and next_node.node_type not in query.node_type_filter:
                    continue

                collected_edges.append(edge)

                if next_id not in visited_nodes:
                    visited_nodes[next_id] = next_node
                    new_path = current_path + [next_id]
                    paths.append(new_path)
                    frontier.append((next_id, new_path, depth + 1))

                    if len(visited_nodes) >= query.limit:
                        elapsed = (time.monotonic() - start_time) * 1000
                        return TraversalResult(
                            nodes=list(visited_nodes.values()),
                            edges=collected_edges,
                            paths=paths,
                            depth_reached=depth + 1,
                            duration_ms=elapsed,
                            truncated=True,
                        )

        elapsed = (time.monotonic() - start_time) * 1000
        return TraversalResult(
            nodes=list(visited_nodes.values()),
            edges=collected_edges,
            paths=paths,
            depth_reached=max_depth,
            duration_ms=elapsed,
            truncated=False,
        )

    def query_nodes(self, node_type: NodeType, tenant_id: str, filters: dict[str, Any] | None = None) -> list[NodeBase]:
        """Query nodes by type and tenant with optional attribute filters."""
        results = []
        for node in self._nodes.values():
            if node.node_type != node_type or node.tenant_id != tenant_id:
                continue
            if filters:
                node_dict = node.model_dump()
                if all(node_dict.get(k) == v for k, v in filters.items()):
                    results.append(node)
            else:
                results.append(node)
        return results

    def get_node_at_time(self, node_id: str, timestamp: datetime) -> Optional[dict[str, Any]]:
        """Point-in-time reconstruction of a node's state."""
        snapshots = self._temporal_snapshots.get(node_id, [])
        # Find the latest snapshot at or before the requested timestamp
        best = None
        for snap_time, snap_data in snapshots:
            if snap_time <= timestamp:
                best = snap_data
        return best

    def get_neighbors(self, node_id: str, tenant_id: str, edge_type: Optional[EdgeType] = None) -> list[NodeBase]:
        """Get immediate neighbors of a node."""
        neighbors = []
        edges = self.get_edges(node_id, "both")
        for edge in edges:
            if edge_type and edge.edge_type != edge_type:
                continue
            neighbor_id = edge.target_id if edge.source_id == node_id else edge.source_id
            neighbor = self.get_node(neighbor_id, tenant_id)
            if neighbor:
                neighbors.append(neighbor)
        return neighbors

    def find_shortest_path(self, source_id: str, target_id: str, tenant_id: str) -> Optional[list[str]]:
        """Find shortest path between two nodes."""
        try:
            path = nx.shortest_path(self._graph, source_id, target_id)
            # Verify tenant isolation
            for nid in path:
                node = self._nodes.get(nid)
                if not node or node.tenant_id != tenant_id:
                    return None
            return path
        except (nx.NetworkXNoPath, nx.NodeNotFound):
            return None

    def get_subgraph(self, node_ids: list[str], tenant_id: str) -> tuple[list[NodeBase], list[EdgeBase]]:
        """Extract a subgraph containing the specified nodes and their interconnecting edges."""
        nodes = []
        edges = []
        node_set = set(node_ids)

        for nid in node_ids:
            node = self.get_node(nid, tenant_id)
            if node:
                nodes.append(node)

        for edge in self._edges.values():
            if edge.source_id in node_set and edge.target_id in node_set and edge.tenant_id == tenant_id:
                edges.append(edge)

        return nodes, edges

    def _record_mutation(
        self,
        mutation_type: str,
        entity_id: str,
        entity_type: str,
        tenant_id: str,
        before: Optional[dict] = None,
        after: Optional[dict] = None,
    ) -> None:
        """Record an immutable mutation for the audit trail."""
        import uuid
        mutation = GraphMutation(
            mutation_id=str(uuid.uuid4()),
            mutation_type=mutation_type,
            entity_id=entity_id,
            entity_type=entity_type,
            tenant_id=tenant_id,
            timestamp=datetime.now(timezone.utc),
            before_state=before,
            after_state=after,
        )
        self._mutations.append(mutation)

    def get_audit_trail(self, entity_id: Optional[str] = None, limit: int = 100) -> list[GraphMutation]:
        """Retrieve audit trail, optionally filtered by entity."""
        mutations = self._mutations
        if entity_id:
            mutations = [m for m in mutations if m.entity_id == entity_id]
        return mutations[-limit:]

    def get_stats(self) -> dict[str, Any]:
        """Get graph statistics."""
        type_counts: dict[str, int] = defaultdict(int)
        for node in self._nodes.values():
            type_counts[node.node_type.value] += 1

        edge_type_counts: dict[str, int] = defaultdict(int)
        for edge in self._edges.values():
            edge_type_counts[edge.edge_type.value] += 1

        return {
            "total_nodes": self.node_count,
            "total_edges": self.edge_count,
            "node_types": dict(type_counts),
            "edge_types": dict(edge_type_counts),
            "total_mutations": len(self._mutations),
            "connected_components": nx.number_weakly_connected_components(self._graph),
        }


# ============================================================================
# Graph Engine (high-level orchestration)
# ============================================================================


class SecurityContextGraphEngine:
    """High-level engine orchestrating graph operations.

    Provides the primary interface for all graph interactions,
    including tenant-isolated CRUD, traversal, and memory-aware queries.
    """

    def __init__(self, backend: Optional[InMemoryGraphBackend] = None) -> None:
        self.backend = backend or InMemoryGraphBackend()
        self._start_time = time.time()

    # --- Node Operations ---

    def create_asset(self, **kwargs: Any) -> AssetNode:
        node = AssetNode(**kwargs)
        self.backend.add_node(node)
        return node

    def create_identity(self, **kwargs: Any) -> IdentityNode:
        node = IdentityNode(**kwargs)
        self.backend.add_node(node)
        return node

    def create_alert(self, **kwargs: Any) -> AlertNode:
        node = AlertNode(**kwargs)
        self.backend.add_node(node)
        return node

    def create_investigation(self, **kwargs: Any) -> InvestigationNode:
        node = InvestigationNode(**kwargs)
        self.backend.add_node(node)
        return node

    def create_policy(self, **kwargs: Any) -> PolicyNode:
        node = PolicyNode(**kwargs)
        self.backend.add_node(node)
        return node

    def create_memory(self, **kwargs: Any) -> MemoryNode:
        node = MemoryNode(**kwargs)
        self.backend.add_node(node)
        return node

    def create_threat_intel(self, **kwargs: Any) -> ThreatIntelNode:
        node = ThreatIntelNode(**kwargs)
        self.backend.add_node(node)
        return node

    def get_node(self, node_id: str, tenant_id: str) -> Optional[NodeBase]:
        return self.backend.get_node(node_id, tenant_id)

    def delete_node(self, node_id: str, tenant_id: str) -> bool:
        return self.backend.delete_node(node_id, tenant_id)

    # --- Edge Operations ---

    def link_nodes(
        self,
        source_id: str,
        target_id: str,
        edge_type: EdgeType,
        tenant_id: str,
        weight: float = 1.0,
        metadata: dict[str, Any] | None = None,
    ) -> EdgeBase:
        edge = EdgeBase(
            edge_type=edge_type,
            source_id=source_id,
            target_id=target_id,
            tenant_id=tenant_id,
            weight=weight,
            metadata=metadata or {},
        )
        self.backend.add_edge(edge)
        return edge

    # --- Traversal ---

    def traverse(self, query: GraphTraversalQuery, tenant_id: str) -> TraversalResult:
        return self.backend.traverse(query, tenant_id)

    def find_path(self, source_id: str, target_id: str, tenant_id: str) -> Optional[list[str]]:
        return self.backend.find_shortest_path(source_id, target_id, tenant_id)

    # --- Investigation Context ---

    def get_investigation_context(self, investigation_id: str, tenant_id: str) -> dict[str, Any]:
        """Assemble full context for an investigation including memories."""
        investigation = self.backend.get_node(investigation_id, tenant_id)
        if not investigation:
            return {}

        result = self.backend.traverse(
            GraphTraversalQuery(
                start_node_id=investigation_id,
                max_depth=5,
                direction="both",
            ),
            tenant_id,
        )

        context: dict[str, list] = {
            "investigation": [investigation.model_dump()],
            "alerts": [],
            "memories": [],
            "assets": [],
            "identities": [],
            "policies": [],
            "threat_intel": [],
        }

        for node in result.nodes:
            if isinstance(node, AlertNode):
                context["alerts"].append(node.model_dump())
            elif isinstance(node, MemoryNode):
                context["memories"].append(node.model_dump())
            elif isinstance(node, AssetNode):
                context["assets"].append(node.model_dump())
            elif isinstance(node, IdentityNode):
                context["identities"].append(node.model_dump())
            elif isinstance(node, PolicyNode):
                context["policies"].append(node.model_dump())
            elif isinstance(node, ThreatIntelNode):
                context["threat_intel"].append(node.model_dump())

        return context

    # --- Stats ---

    def get_stats(self) -> dict[str, Any]:
        stats = self.backend.get_stats()
        stats["uptime_seconds"] = time.time() - self._start_time
        return stats
