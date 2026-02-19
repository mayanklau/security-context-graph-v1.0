"""Agent Interface Layer.

Provides the interface between AI agents and the Security Context Graph,
including context window assembly, reasoning chain logging, confidence
calibration, and multi-agent coordination primitives.
"""

from __future__ import annotations

import logging
import time
import uuid
from datetime import datetime, timezone
from typing import Any, Optional

from src.models import (
    AgentType,
    AgentVerdict,
    AlertNode,
    ContextWindow,
    EdgeType,
    GraphTraversalQuery,
    InvestigationNode,
    InvestigationStatus,
    MemoryContextType,
    MemoryNode,
    MemoryQuery,
    NodeType,
    PolicyNode,
    ReasoningStep,
    ThreatIntelNode,
    VerdictConfidence,
)
from src.core.graph_engine import SecurityContextGraphEngine
from src.memory.memory_manager import MemoryManager

logger = logging.getLogger(__name__)


class ContextAssembler:
    """Assembles context windows for AI agent reasoning.

    Retrieves and ranks relevant information from the SCG, including
    memories, alerts, policies, and threat intel, to create an optimized
    context window for agent consumption.
    """

    def __init__(
        self,
        graph_engine: SecurityContextGraphEngine,
        memory_manager: MemoryManager,
        max_context_tokens: int = 8000,
    ) -> None:
        self.graph = graph_engine
        self.memory = memory_manager
        self.max_context_tokens = max_context_tokens

    def assemble_context(
        self,
        investigation_id: str,
        tenant_id: str,
        agent_type: AgentType,
        focus_alert_ids: list[str] | None = None,
    ) -> ContextWindow:
        """Assemble a complete context window for agent reasoning."""
        start_time = time.monotonic()
        context = ContextWindow(investigation_id=investigation_id)

        investigation = self.graph.get_node(investigation_id, tenant_id)
        if not investigation or not isinstance(investigation, InvestigationNode):
            logger.warning(f"Investigation {investigation_id} not found")
            return context

        # 1. Get investigation's direct context via graph traversal
        traversal_depth = self._get_traversal_depth(agent_type)
        traversal = self.graph.traverse(
            GraphTraversalQuery(
                start_node_id=investigation_id,
                max_depth=traversal_depth,
                direction="both",
            ),
            tenant_id,
        )

        # 2. Categorize traversal results
        for node in traversal.nodes:
            if isinstance(node, AlertNode):
                context.alert_context.append(self._summarize_alert(node))
            elif isinstance(node, PolicyNode):
                context.applicable_policies.append(self._summarize_policy(node))
            elif isinstance(node, ThreatIntelNode):
                context.threat_intel_matches.append(self._summarize_threat_intel(node))

        # 3. Retrieve relevant memories
        query_text = self._build_memory_query(investigation, context)
        memory_results = self.memory.query_memories(
            MemoryQuery(
                query_text=query_text,
                tenant_id=tenant_id,
                max_results=self._get_memory_limit(agent_type),
                min_confidence=self._get_min_confidence(agent_type),
            )
        )
        context.relevant_memories = [m for m, _ in memory_results]

        # 4. Get similar past investigations
        context.related_investigations = self._find_similar_investigations(
            investigation, tenant_id
        )

        # 5. Get asset and identity context
        context.asset_context = self._get_asset_context(traversal.nodes, tenant_id)
        context.identity_context = self._get_identity_context(traversal.nodes, tenant_id)

        # 6. Estimate token count
        context.total_tokens_estimate = self._estimate_tokens(context)
        context.assembly_time_ms = int((time.monotonic() - start_time) * 1000)

        logger.info(
            f"Context assembled for investigation {investigation_id}: "
            f"{len(context.alert_context)} alerts, {len(context.relevant_memories)} memories, "
            f"~{context.total_tokens_estimate} tokens in {context.assembly_time_ms}ms"
        )

        return context

    def _get_traversal_depth(self, agent_type: AgentType) -> int:
        """Get traversal depth based on agent type."""
        depth_map = {
            AgentType.TRIAGE: 2,
            AgentType.DETECTION: 4,
            AgentType.THREAT_INTEL: 3,
            AgentType.INVESTIGATION: 6,
            AgentType.RESPONSE: 4,
            AgentType.MEMORY: 5,
        }
        return depth_map.get(agent_type, 3)

    def _get_memory_limit(self, agent_type: AgentType) -> int:
        limit_map = {
            AgentType.TRIAGE: 10,
            AgentType.DETECTION: 20,
            AgentType.INVESTIGATION: 30,
            AgentType.RESPONSE: 15,
        }
        return limit_map.get(agent_type, 15)

    def _get_min_confidence(self, agent_type: AgentType) -> float:
        confidence_map = {
            AgentType.TRIAGE: 0.5,
            AgentType.DETECTION: 0.3,
            AgentType.INVESTIGATION: 0.2,
        }
        return confidence_map.get(agent_type, 0.4)

    def _build_memory_query(self, investigation: InvestigationNode, context: ContextWindow) -> str:
        """Build a semantic query for memory retrieval."""
        parts = [investigation.title, investigation.description]
        for alert in context.alert_context[:5]:
            parts.append(alert.get("title", ""))
        return " ".join(filter(None, parts))

    def _summarize_alert(self, alert: AlertNode) -> dict[str, Any]:
        return {
            "id": alert.id,
            "title": alert.title,
            "severity": alert.severity.value,
            "source": alert.alert_source,
            "mitre_tactics": alert.mitre_tactics,
            "mitre_techniques": alert.mitre_techniques,
            "triggered_at": alert.triggered_at.isoformat(),
        }

    def _summarize_policy(self, policy: PolicyNode) -> dict[str, Any]:
        return {
            "id": policy.id,
            "name": policy.name,
            "type": policy.policy_type,
            "content_preview": policy.content[:500],
            "is_active": policy.is_active,
        }

    def _summarize_threat_intel(self, ti: ThreatIntelNode) -> dict[str, Any]:
        return {
            "id": ti.id,
            "type": ti.intel_type,
            "value": ti.value,
            "source": ti.source_feed,
            "confidence": ti.confidence,
            "mitre_mappings": ti.mitre_mappings,
        }

    def _find_similar_investigations(
        self, investigation: InvestigationNode, tenant_id: str
    ) -> list[dict[str, Any]]:
        """Find past investigations similar to the current one."""
        all_investigations = self.graph.backend.query_nodes(
            NodeType.INVESTIGATION, tenant_id
        )
        similar = []
        for inv in all_investigations:
            if not isinstance(inv, InvestigationNode) or inv.id == investigation.id:
                continue
            if inv.status in (
                InvestigationStatus.CLOSED_TRUE_POSITIVE,
                InvestigationStatus.CLOSED_FALSE_POSITIVE,
                InvestigationStatus.CLOSED_BENIGN,
            ):
                # Simple keyword overlap for now (use embeddings in production)
                title_words = set(investigation.title.lower().split())
                other_words = set(inv.title.lower().split())
                overlap = len(title_words & other_words)
                if overlap >= 2:
                    similar.append({
                        "id": inv.id,
                        "title": inv.title,
                        "status": inv.status.value,
                        "verdict": inv.verdict,
                        "word_overlap": overlap,
                    })

        similar.sort(key=lambda x: x["word_overlap"], reverse=True)
        return similar[:5]

    def _get_asset_context(self, nodes: list, tenant_id: str) -> list[dict[str, Any]]:
        from src.models import AssetNode
        return [
            {"id": n.id, "hostname": n.hostname, "criticality": n.criticality.value, "owner": n.owner_identity_id}
            for n in nodes if isinstance(n, AssetNode)
        ]

    def _get_identity_context(self, nodes: list, tenant_id: str) -> list[dict[str, Any]]:
        from src.models import IdentityNode
        return [
            {"id": n.id, "username": n.username, "role": n.role, "risk_score": n.risk_score}
            for n in nodes if isinstance(n, IdentityNode)
        ]

    def _estimate_tokens(self, context: ContextWindow) -> int:
        """Rough token estimation (4 chars per token)."""
        import json
        text = json.dumps(context.model_dump(), default=str)
        return len(text) // 4


# ============================================================================
# Reasoning Audit Store
# ============================================================================


class ReasoningAuditStore:
    """Immutable store for agent reasoning chains and verdicts."""

    def __init__(self) -> None:
        self._verdicts: list[AgentVerdict] = []
        self._reasoning_chains: dict[str, list[ReasoningStep]] = {}

    def record_verdict(self, verdict: AgentVerdict) -> None:
        """Record an agent's verdict with full attribution."""
        self._verdicts.append(verdict)
        self._reasoning_chains[verdict.verdict_id] = verdict.reasoning_chain
        logger.info(
            f"Verdict recorded: agent={verdict.agent_type.value} "
            f"investigation={verdict.investigation_id} "
            f"confidence={verdict.confidence_score:.2f}"
        )

    def get_verdicts_for_investigation(self, investigation_id: str) -> list[AgentVerdict]:
        return [v for v in self._verdicts if v.investigation_id == investigation_id]

    def get_reasoning_chain(self, verdict_id: str) -> list[ReasoningStep]:
        return self._reasoning_chains.get(verdict_id, [])

    def get_verdict_accuracy_stats(self) -> dict[str, Any]:
        """Compute verdict accuracy statistics for calibration."""
        total = len(self._verdicts)
        if total == 0:
            return {"total": 0}

        by_confidence = {"high": [], "medium": [], "low": [], "insufficient_data": []}
        for v in self._verdicts:
            by_confidence[v.confidence.value].append(v)

        return {
            "total_verdicts": total,
            "by_confidence": {k: len(v) for k, v in by_confidence.items()},
            "avg_confidence_score": sum(v.confidence_score for v in self._verdicts) / total,
            "with_human_override": sum(1 for v in self._verdicts if v.human_override),
        }


# ============================================================================
# Agent Coordinator
# ============================================================================


class AgentCoordinator:
    """Multi-agent coordination primitives.

    Handles locking, claiming, and handoff semantics for concurrent
    agent operations on the Security Context Graph.
    """

    def __init__(self) -> None:
        self._locks: dict[str, str] = {}  # entity_id -> agent_id
        self._claims: dict[str, str] = {}  # investigation_id -> agent_id
        self._handoff_queue: list[dict[str, Any]] = []

    def claim_investigation(self, investigation_id: str, agent_id: str) -> bool:
        """Claim an investigation for exclusive processing."""
        if investigation_id in self._claims:
            current = self._claims[investigation_id]
            if current != agent_id:
                logger.info(f"Investigation {investigation_id} already claimed by {current}")
                return False
        self._claims[investigation_id] = agent_id
        return True

    def release_investigation(self, investigation_id: str, agent_id: str) -> bool:
        """Release a claimed investigation."""
        if self._claims.get(investigation_id) == agent_id:
            del self._claims[investigation_id]
            return True
        return False

    def handoff(
        self,
        investigation_id: str,
        from_agent: str,
        to_agent_type: AgentType,
        context: dict[str, Any] | None = None,
    ) -> str:
        """Hand off an investigation to another agent type."""
        handoff_id = str(uuid.uuid4())
        self._handoff_queue.append({
            "handoff_id": handoff_id,
            "investigation_id": investigation_id,
            "from_agent": from_agent,
            "to_agent_type": to_agent_type.value,
            "context": context or {},
            "timestamp": datetime.now(timezone.utc).isoformat(),
        })
        # Release current claim
        self.release_investigation(investigation_id, from_agent)
        logger.info(f"Handoff {handoff_id}: {from_agent} -> {to_agent_type.value}")
        return handoff_id

    def get_pending_handoffs(self, agent_type: AgentType) -> list[dict[str, Any]]:
        """Get pending handoffs for a specific agent type."""
        return [h for h in self._handoff_queue if h["to_agent_type"] == agent_type.value]

    def acknowledge_handoff(self, handoff_id: str, agent_id: str) -> bool:
        """Acknowledge receipt of a handoff."""
        for i, h in enumerate(self._handoff_queue):
            if h["handoff_id"] == handoff_id:
                self.claim_investigation(h["investigation_id"], agent_id)
                self._handoff_queue.pop(i)
                return True
        return False


# ============================================================================
# Base Agent Interface
# ============================================================================


class BaseSOCAgent:
    """Base class for all SOC AI agents.

    Provides common functionality for graph interaction, context
    retrieval, and verdict recording.
    """

    def __init__(
        self,
        agent_type: AgentType,
        graph_engine: SecurityContextGraphEngine,
        context_assembler: ContextAssembler,
        audit_store: ReasoningAuditStore,
        coordinator: AgentCoordinator,
    ) -> None:
        self.agent_id = f"{agent_type.value}-{uuid.uuid4().hex[:8]}"
        self.agent_type = agent_type
        self.graph = graph_engine
        self.context_assembler = context_assembler
        self.audit_store = audit_store
        self.coordinator = coordinator
        self._reasoning_steps: list[ReasoningStep] = []

    def process_investigation(self, investigation_id: str, tenant_id: str) -> Optional[AgentVerdict]:
        """Main entry point: process an investigation and produce a verdict."""
        # Claim the investigation
        if not self.coordinator.claim_investigation(investigation_id, self.agent_id):
            logger.info(f"Cannot claim investigation {investigation_id}")
            return None

        try:
            self._reasoning_steps = []

            # Assemble context
            self._add_step("assemble_context", "Requesting context assembly", "")
            context = self.context_assembler.assemble_context(
                investigation_id, tenant_id, self.agent_type
            )
            self._reasoning_steps[-1].output_summary = (
                f"Context: {len(context.alert_context)} alerts, "
                f"{len(context.relevant_memories)} memories, "
                f"~{context.total_tokens_estimate} tokens"
            )

            # Run agent-specific analysis
            verdict = self.analyze(context, tenant_id)

            if verdict:
                verdict.reasoning_chain = self._reasoning_steps
                self.audit_store.record_verdict(verdict)

            return verdict

        finally:
            self.coordinator.release_investigation(investigation_id, self.agent_id)

    def analyze(self, context: ContextWindow, tenant_id: str) -> Optional[AgentVerdict]:
        """Override in subclass: perform agent-specific analysis."""
        raise NotImplementedError

    def _add_step(
        self,
        action: str,
        input_summary: str,
        output_summary: str,
        memory_ids: list[str] | None = None,
    ) -> ReasoningStep:
        step = ReasoningStep(
            step_number=len(self._reasoning_steps) + 1,
            action=action,
            input_summary=input_summary,
            output_summary=output_summary,
            memory_ids_referenced=memory_ids or [],
        )
        self._reasoning_steps.append(step)
        return step

    def _compute_confidence(
        self,
        memory_support: float,
        alert_severity_factor: float,
        evidence_completeness: float,
    ) -> tuple[VerdictConfidence, float]:
        """Compute calibrated confidence from multiple factors."""
        score = (
            0.4 * memory_support
            + 0.3 * alert_severity_factor
            + 0.3 * evidence_completeness
        )
        score = min(max(score, 0.0), 1.0)

        if score >= 0.85:
            level = VerdictConfidence.HIGH
        elif score >= 0.6:
            level = VerdictConfidence.MEDIUM
        elif score >= 0.3:
            level = VerdictConfidence.LOW
        else:
            level = VerdictConfidence.INSUFFICIENT_DATA

        return level, round(score, 3)


# ============================================================================
# Triage Agent Implementation
# ============================================================================


class TriageAgent(BaseSOCAgent):
    """Triage agent for initial alert assessment and prioritization."""

    def __init__(self, graph_engine, context_assembler, audit_store, coordinator):
        super().__init__(AgentType.TRIAGE, graph_engine, context_assembler, audit_store, coordinator)

    def analyze(self, context: ContextWindow, tenant_id: str) -> Optional[AgentVerdict]:
        """Perform triage analysis using context memories."""

        # Step 1: Analyze alerts
        self._add_step("analyze_alerts", f"Analyzing {len(context.alert_context)} alerts", "")
        severity_scores = {"critical": 1.0, "high": 0.8, "medium": 0.5, "low": 0.2, "informational": 0.1}
        max_severity = max(
            (severity_scores.get(a.get("severity", "medium"), 0.5) for a in context.alert_context),
            default=0.5,
        )
        self._reasoning_steps[-1].output_summary = f"Max severity factor: {max_severity}"

        # Step 2: Check memories for precedent
        memory_ids = [m.id for m in context.relevant_memories]
        self._add_step(
            "check_memories",
            f"Checking {len(context.relevant_memories)} relevant memories",
            "",
            memory_ids=memory_ids[:5],
        )

        # Check for false positive precedents
        fp_memories = [
            m for m in context.relevant_memories
            if any("false_positive" in t for t in m.tags) or
            m.context_type == MemoryContextType.INVESTIGATION_PRECEDENT
        ]
        memory_support = len(fp_memories) / max(len(context.relevant_memories), 1)
        self._reasoning_steps[-1].output_summary = (
            f"Found {len(fp_memories)} precedent memories, support={memory_support:.2f}"
        )

        # Step 3: Check threat intel
        self._add_step(
            "check_threat_intel",
            f"Checking {len(context.threat_intel_matches)} threat intel matches",
            "",
        )
        ti_factor = min(len(context.threat_intel_matches) * 0.2, 1.0)
        self._reasoning_steps[-1].output_summary = f"Threat intel factor: {ti_factor}"

        # Step 4: Compute verdict
        evidence_completeness = min(
            (len(context.alert_context) * 0.2 + len(context.relevant_memories) * 0.1 + ti_factor),
            1.0,
        )

        confidence_level, confidence_score = self._compute_confidence(
            memory_support=1 - memory_support,  # Less FP precedent = more confident it's real
            alert_severity_factor=max_severity,
            evidence_completeness=evidence_completeness,
        )

        # Generate verdict
        if fp_memories and memory_support > 0.5:
            verdict_text = "Likely false positive based on historical precedent"
        elif max_severity >= 0.8 and ti_factor > 0:
            verdict_text = "High-severity alert with threat intel correlation - escalate immediately"
        elif max_severity >= 0.5:
            verdict_text = "Medium-severity alert requiring further investigation"
        else:
            verdict_text = "Low-severity alert - monitor and close if no escalation within 24h"

        evidence_gaps = []
        if not context.relevant_memories:
            evidence_gaps.append("No historical memories available for this alert pattern")
        if not context.threat_intel_matches:
            evidence_gaps.append("No threat intelligence correlation found")
        if not context.asset_context:
            evidence_gaps.append("Asset ownership context missing")

        return AgentVerdict(
            agent_type=self.agent_type,
            agent_id=self.agent_id,
            investigation_id=context.investigation_id,
            verdict=verdict_text,
            confidence=confidence_level,
            confidence_score=confidence_score,
            memories_used=memory_ids,
            evidence_gaps=evidence_gaps,
        )
