"""Memory Management Engine.

Handles memory extraction, embedding, deduplication, confidence scoring,
decay, conflict detection, and retrieval for the Security Context Graph.
"""

from __future__ import annotations

import logging
import time
import uuid
from datetime import datetime, timezone, timedelta
from typing import Any, Optional

import numpy as np
from sklearn.metrics.pairwise import cosine_similarity

from src.models import (
    EdgeType,
    InvestigationNode,
    InvestigationStatus,
    MemoryContextType,
    MemoryNode,
    MemoryQuery,
    NodeType,
    SourceReference,
)
from src.core.graph_engine import SecurityContextGraphEngine

logger = logging.getLogger(__name__)


class EmbeddingEngine:
    """Manages text-to-vector embeddings for semantic memory operations.

    Uses a lightweight local model by default. In production, swap to
    a hosted embedding service for better throughput.
    """

    def __init__(self, dimension: int = 384) -> None:
        self.dimension = dimension
        self._model = None

    def _get_model(self):
        """Lazy-load the embedding model."""
        if self._model is None:
            try:
                from sentence_transformers import SentenceTransformer
                self._model = SentenceTransformer("all-MiniLM-L6-v2")
            except ImportError:
                logger.warning("sentence-transformers not available, using random embeddings")
                self._model = "fallback"
        return self._model

    def embed(self, text: str) -> list[float]:
        """Generate embedding vector for text."""
        model = self._get_model()
        if model == "fallback":
            # Deterministic pseudo-random embedding for testing
            np.random.seed(hash(text) % (2**32))
            return np.random.randn(self.dimension).tolist()
        return model.encode(text).tolist()

    def embed_batch(self, texts: list[str]) -> list[list[float]]:
        """Generate embeddings for a batch of texts."""
        model = self._get_model()
        if model == "fallback":
            return [self.embed(t) for t in texts]
        return model.encode(texts).tolist()

    def compute_similarity(self, embedding_a: list[float], embedding_b: list[float]) -> float:
        """Compute cosine similarity between two embeddings."""
        a = np.array(embedding_a).reshape(1, -1)
        b = np.array(embedding_b).reshape(1, -1)
        return float(cosine_similarity(a, b)[0][0])


class MemoryManager:
    """Manages the lifecycle of operational memories in the SCG.

    Responsibilities:
    - Extract memories from completed investigations
    - Embed and store memories with provenance
    - Deduplicate semantically similar memories
    - Apply confidence decay over time
    - Detect and flag conflicting memories
    - Retrieve relevant memories for agent queries
    """

    def __init__(
        self,
        graph_engine: SecurityContextGraphEngine,
        embedding_engine: Optional[EmbeddingEngine] = None,
        similarity_threshold: float = 0.92,
        confidence_decay_rate: float = 0.01,
        max_memory_age_days: int = 365,
    ) -> None:
        self.graph = graph_engine
        self.embeddings = embedding_engine or EmbeddingEngine()
        self.similarity_threshold = similarity_threshold
        self.confidence_decay_rate = confidence_decay_rate
        self.max_memory_age_days = max_memory_age_days

    # ========================================================================
    # Memory Extraction
    # ========================================================================

    def extract_memories_from_investigation(
        self,
        investigation_id: str,
        tenant_id: str,
        extractor_hints: list[str] | None = None,
    ) -> list[MemoryNode]:
        """Extract operational memories from a completed investigation.

        Analyzes the investigation context, alerts, verdicts, and analyst notes
        to generate structured memory nodes that capture the 'why' behind the data.
        """
        investigation = self.graph.get_node(investigation_id, tenant_id)
        if not investigation or not isinstance(investigation, InvestigationNode):
            logger.warning(f"Investigation {investigation_id} not found")
            return []

        if investigation.status not in (
            InvestigationStatus.CLOSED_TRUE_POSITIVE,
            InvestigationStatus.CLOSED_FALSE_POSITIVE,
            InvestigationStatus.CLOSED_BENIGN,
        ):
            logger.info(f"Investigation {investigation_id} not yet closed, skipping extraction")
            return []

        context = self.graph.get_investigation_context(investigation_id, tenant_id)
        extracted_memories: list[MemoryNode] = []

        # Extract verdict-based memory
        if investigation.verdict:
            memory = self._create_verdict_memory(investigation, context, tenant_id)
            if memory:
                extracted_memories.append(memory)

        # Extract pattern-based memories from alert correlations
        alert_memories = self._extract_alert_pattern_memories(context, tenant_id)
        extracted_memories.extend(alert_memories)

        # Extract policy-related memories
        policy_memories = self._extract_policy_memories(context, tenant_id)
        extracted_memories.extend(policy_memories)

        # Deduplicate against existing memories
        deduplicated = self._deduplicate_memories(extracted_memories, tenant_id)

        # Store memories in the graph
        for memory in deduplicated:
            self.graph.backend.add_node(memory)
            # Link memory to investigation
            self.graph.link_nodes(
                source_id=investigation_id,
                target_id=memory.id,
                edge_type=EdgeType.REMEMBERS,
                tenant_id=tenant_id,
                weight=memory.confidence,
            )

        logger.info(
            f"Extracted {len(deduplicated)} memories from investigation {investigation_id} "
            f"({len(extracted_memories) - len(deduplicated)} duplicates removed)"
        )
        return deduplicated

    def _create_verdict_memory(
        self,
        investigation: InvestigationNode,
        context: dict[str, Any],
        tenant_id: str,
    ) -> Optional[MemoryNode]:
        """Create a memory from an investigation's verdict."""
        content = (
            f"Investigation '{investigation.title}' was closed as {investigation.status.value}. "
            f"Verdict: {investigation.verdict}. "
        )
        if investigation.verdict_confidence:
            content += f"Confidence: {investigation.verdict_confidence.value}. "

        alert_count = len(context.get("alerts", []))
        if alert_count:
            content += f"Involved {alert_count} correlated alerts. "

        embedding = self.embeddings.embed(content)

        return MemoryNode(
            tenant_id=tenant_id,
            content=content,
            embedding=embedding,
            context_type=MemoryContextType.INVESTIGATION_PRECEDENT,
            confidence=0.8 if investigation.status != InvestigationStatus.CLOSED_FALSE_POSITIVE else 0.9,
            source_chain=[
                SourceReference(
                    source_type="investigation",
                    source_id=investigation.id,
                    source_system="scg",
                )
            ],
            tags=[
                f"investigation:{investigation.id}",
                f"verdict:{investigation.status.value}",
            ],
        )

    def _extract_alert_pattern_memories(
        self,
        context: dict[str, Any],
        tenant_id: str,
    ) -> list[MemoryNode]:
        """Extract memories from alert patterns within an investigation."""
        memories = []
        alerts = context.get("alerts", [])

        if len(alerts) < 2:
            return memories

        # Group alerts by source
        source_groups: dict[str, list] = {}
        for alert in alerts:
            src = alert.get("alert_source", "unknown")
            source_groups.setdefault(src, []).append(alert)

        for source, group in source_groups.items():
            if len(group) >= 2:
                severities = [a.get("severity", "unknown") for a in group]
                content = (
                    f"Pattern detected: {len(group)} alerts from {source} "
                    f"correlated in a single investigation. "
                    f"Severity distribution: {', '.join(severities)}. "
                    f"This pattern may indicate a coordinated attack chain."
                )
                embedding = self.embeddings.embed(content)
                memories.append(
                    MemoryNode(
                        tenant_id=tenant_id,
                        content=content,
                        embedding=embedding,
                        context_type=MemoryContextType.THREAT_PATTERN,
                        confidence=0.6,
                        source_chain=[
                            SourceReference(
                                source_type="alert_correlation",
                                source_id=a.get("id", "unknown"),
                                source_system=source,
                            )
                            for a in group[:5]
                        ],
                        tags=[f"source:{source}", "pattern:multi_alert_correlation"],
                    )
                )

        return memories

    def _extract_policy_memories(
        self,
        context: dict[str, Any],
        tenant_id: str,
    ) -> list[MemoryNode]:
        """Extract memories from policy applications during investigation."""
        memories = []
        policies = context.get("policies", [])

        for policy in policies:
            content = (
                f"Policy '{policy.get('name', 'unknown')}' was relevant during investigation. "
                f"Type: {policy.get('policy_type', 'unknown')}. "
                f"This policy should be considered in future similar investigations."
            )
            embedding = self.embeddings.embed(content)
            memories.append(
                MemoryNode(
                    tenant_id=tenant_id,
                    content=content,
                    embedding=embedding,
                    context_type=MemoryContextType.POLICY_DIRECTIVE,
                    confidence=0.7,
                    source_chain=[
                        SourceReference(
                            source_type="policy",
                            source_id=policy.get("id", "unknown"),
                            source_system="scg",
                        )
                    ],
                    tags=[f"policy:{policy.get('name', 'unknown')}"],
                )
            )

        return memories

    # ========================================================================
    # Memory Deduplication
    # ========================================================================

    def _deduplicate_memories(
        self,
        new_memories: list[MemoryNode],
        tenant_id: str,
    ) -> list[MemoryNode]:
        """Deduplicate new memories against existing ones using semantic similarity."""
        existing_memories = self.graph.backend.query_nodes(
            NodeType.MEMORY, tenant_id
        )

        existing_embeddings = []
        for m in existing_memories:
            if isinstance(m, MemoryNode) and m.embedding:
                existing_embeddings.append((m, m.embedding))

        deduplicated = []
        for new_memory in new_memories:
            if not new_memory.embedding:
                deduplicated.append(new_memory)
                continue

            is_duplicate = False
            for existing, existing_emb in existing_embeddings:
                sim = self.embeddings.compute_similarity(new_memory.embedding, existing_emb)
                if sim >= self.similarity_threshold:
                    # Merge: boost confidence of existing memory
                    logger.info(
                        f"Memory duplicate detected (similarity={sim:.3f}), "
                        f"boosting existing memory {existing.id}"
                    )
                    if isinstance(existing, MemoryNode):
                        existing.corroboration_score += 1.0
                        existing.confidence = min(existing.confidence + 0.05, 1.0)
                        existing.corroborating_sources.append(new_memory.source_chain[0].source_id if new_memory.source_chain else "unknown")
                    is_duplicate = True
                    break

            if not is_duplicate:
                deduplicated.append(new_memory)

        return deduplicated

    # ========================================================================
    # Memory Retrieval
    # ========================================================================

    def query_memories(self, query: MemoryQuery) -> list[tuple[MemoryNode, float]]:
        """Retrieve relevant memories for an agent query.

        Returns memories ranked by a weighted combination of:
        - Semantic relevance (cosine similarity)
        - Recency (exponential decay by age)
        - Confidence (memory confidence score)
        """
        start_time = time.monotonic()

        all_memories = self.graph.backend.query_nodes(
            NodeType.MEMORY, query.tenant_id
        )

        # Filter by context type
        candidates = []
        for m in all_memories:
            if not isinstance(m, MemoryNode):
                continue
            if query.context_types and m.context_type not in query.context_types:
                continue
            if m.confidence < query.min_confidence:
                continue
            if not query.include_expired and m.expires_at and m.expires_at < datetime.now(timezone.utc):
                continue
            candidates.append(m)

        if not candidates:
            return []

        # Compute query embedding
        query_embedding = self.embeddings.embed(query.query_text)

        # Score each candidate
        scored: list[tuple[MemoryNode, float]] = []
        now = datetime.now(timezone.utc)

        for memory in candidates:
            # Semantic relevance
            if memory.embedding:
                relevance = self.embeddings.compute_similarity(query_embedding, memory.embedding)
            else:
                relevance = 0.0

            # Recency score (exponential decay)
            age_hours = (now - memory.created_at).total_seconds() / 3600
            recency = np.exp(-0.001 * age_hours)

            # Composite score
            score = (
                query.relevance_weight * relevance
                + query.recency_weight * recency
                + 0.1 * memory.confidence
            )
            scored.append((memory, float(score)))

        # Sort by score descending
        scored.sort(key=lambda x: x[1], reverse=True)

        # Truncate to max results
        results = scored[: query.max_results]

        # Update usage counts
        for memory, _ in results:
            memory.usage_count += 1
            memory.last_used_at = now

        elapsed = (time.monotonic() - start_time) * 1000
        logger.info(f"Memory query returned {len(results)} results in {elapsed:.1f}ms")

        return results

    # ========================================================================
    # Memory Maintenance
    # ========================================================================

    def apply_confidence_decay(self, tenant_id: str) -> int:
        """Apply time-based confidence decay to all memories.

        Returns number of memories affected.
        """
        memories = self.graph.backend.query_nodes(NodeType.MEMORY, tenant_id)
        affected = 0
        now = datetime.now(timezone.utc)

        for m in memories:
            if not isinstance(m, MemoryNode):
                continue

            age_days = (now - m.created_at).days

            # Skip recently validated memories
            if m.validated_at and (now - m.validated_at).days < 30:
                continue

            # Apply decay
            new_confidence = m.confidence * (1 - m.decay_rate)

            # Boost for high corroboration
            if m.corroboration_score >= 3:
                new_confidence = max(new_confidence, m.confidence * 0.99)

            if abs(new_confidence - m.confidence) > 0.001:
                m.confidence = round(new_confidence, 4)
                affected += 1

            # Mark expired if too old
            if age_days > self.max_memory_age_days and not m.is_validated:
                m.expires_at = now

        logger.info(f"Applied confidence decay to {affected} memories for tenant {tenant_id}")
        return affected

    def detect_conflicts(self, tenant_id: str) -> list[tuple[MemoryNode, MemoryNode, float]]:
        """Detect potentially conflicting memories.

        Uses semantic similarity to find memories that are similar in topic
        but may contain contradictory information.
        """
        memories = [
            m for m in self.graph.backend.query_nodes(NodeType.MEMORY, tenant_id)
            if isinstance(m, MemoryNode) and m.embedding
        ]

        conflicts = []
        for i, m1 in enumerate(memories):
            for m2 in memories[i + 1:]:
                sim = self.embeddings.compute_similarity(m1.embedding, m2.embedding)
                # Similar but not identical = potential conflict
                if 0.7 <= sim < self.similarity_threshold:
                    # Check if they have different verdicts in their tags
                    m1_verdicts = {t for t in m1.tags if t.startswith("verdict:")}
                    m2_verdicts = {t for t in m2.tags if t.startswith("verdict:")}
                    if m1_verdicts and m2_verdicts and m1_verdicts != m2_verdicts:
                        conflicts.append((m1, m2, sim))
                        # Create CONTRADICTS edge
                        try:
                            self.graph.link_nodes(
                                source_id=m1.id,
                                target_id=m2.id,
                                edge_type=EdgeType.CONTRADICTS,
                                tenant_id=tenant_id,
                                weight=sim,
                            )
                        except Exception as e:
                            logger.warning(f"Failed to create CONTRADICTS edge: {e}")

        logger.info(f"Detected {len(conflicts)} potential memory conflicts for tenant {tenant_id}")
        return conflicts

    def validate_memory(
        self,
        memory_id: str,
        tenant_id: str,
        validated_by: str,
        approved: bool,
    ) -> Optional[MemoryNode]:
        """Human-in-the-loop memory validation."""
        memory = self.graph.get_node(memory_id, tenant_id)
        if not memory or not isinstance(memory, MemoryNode):
            return None

        now = datetime.now(timezone.utc)
        memory.is_validated = approved
        memory.validated_by = validated_by
        memory.validated_at = now

        if approved:
            memory.confidence = min(memory.confidence + 0.15, 1.0)
        else:
            memory.confidence = max(memory.confidence - 0.3, 0.0)
            memory.expires_at = now  # Expire rejected memories

        memory.version += 1
        self.graph.backend.update_node(memory)
        return memory

    # ========================================================================
    # Manual Memory Creation
    # ========================================================================

    def create_tribal_knowledge(
        self,
        content: str,
        tenant_id: str,
        tags: list[str] | None = None,
        source_description: str = "manual_entry",
    ) -> MemoryNode:
        """Create a tribal knowledge memory from analyst input."""
        embedding = self.embeddings.embed(content)

        memory = MemoryNode(
            tenant_id=tenant_id,
            content=content,
            embedding=embedding,
            context_type=MemoryContextType.TRIBAL_KNOWLEDGE,
            confidence=0.7,  # Manual entries start at moderate confidence
            source_chain=[
                SourceReference(
                    source_type="manual",
                    source_id=str(uuid.uuid4()),
                    source_system=source_description,
                )
            ],
            tags=tags or [],
        )

        self.graph.backend.add_node(memory)
        return memory
