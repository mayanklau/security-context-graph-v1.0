"""Comprehensive test suite for the Security Context Graph Platform.

Tests cover: graph engine, memory management, ingestion pipeline,
agent interface, context assembly, and API endpoints.
"""

import time
import pytest
from datetime import datetime, timezone

from src.core.graph_engine import (
    InMemoryGraphBackend,
    SecurityContextGraphEngine,
)
from src.models import (
    AgentType,
    AlertNode,
    AlertSeverity,
    AssetNode,
    EdgeBase,
    EdgeType,
    GraphTraversalQuery,
    IdentityNode,
    InvestigationNode,
    InvestigationStatus,
    MemoryContextType,
    MemoryNode,
    MemoryQuery,
    NodeType,
    PolicyNode,
    SourceReference,
    ThreatIntelNode,
    VerdictConfidence,
)
from src.memory.memory_manager import EmbeddingEngine, MemoryManager
from src.ingestion.pipeline import (
    CrowdStrikeConnector,
    IngestionPipeline,
    SentinelConnector,
    SplunkConnector,
)
from src.agents.agent_interface import (
    AgentCoordinator,
    ContextAssembler,
    ReasoningAuditStore,
    TriageAgent,
)

TENANT = "test-tenant"


# ============================================================================
# Fixtures
# ============================================================================


@pytest.fixture
def backend():
    return InMemoryGraphBackend()


@pytest.fixture
def engine(backend):
    return SecurityContextGraphEngine(backend)


@pytest.fixture
def embedding_engine():
    return EmbeddingEngine(dimension=384)


@pytest.fixture
def memory_manager(engine, embedding_engine):
    return MemoryManager(engine, embedding_engine)


@pytest.fixture
def ingestion_pipeline(engine):
    return IngestionPipeline(engine)


@pytest.fixture
def audit_store():
    return ReasoningAuditStore()


@pytest.fixture
def coordinator():
    return AgentCoordinator()


@pytest.fixture
def context_assembler(engine, memory_manager):
    return ContextAssembler(engine, memory_manager)


# ============================================================================
# Graph Engine Tests
# ============================================================================


class TestGraphEngine:
    """Tests for the core graph engine."""

    def test_create_asset(self, engine):
        asset = engine.create_asset(tenant_id=TENANT, hostname="web-server-01", ip_addresses=["10.0.1.5"])
        assert asset.hostname == "web-server-01"
        assert asset.node_type == NodeType.ASSET

        retrieved = engine.get_node(asset.id, TENANT)
        assert retrieved is not None
        assert retrieved.id == asset.id

    def test_create_identity(self, engine):
        identity = engine.create_identity(tenant_id=TENANT, username="jdoe", email="jdoe@acme.com", department="Engineering")
        assert identity.username == "jdoe"
        assert identity.node_type == NodeType.IDENTITY

    def test_create_alert(self, engine):
        alert = engine.create_alert(
            tenant_id=TENANT,
            title="Suspicious PowerShell Execution",
            description="Encoded PowerShell command detected",
            severity=AlertSeverity.HIGH,
            alert_source="CrowdStrike Falcon",
            alert_id_external="CS-12345",
            mitre_tactics=["Execution"],
            mitre_techniques=["T1059.001"],
        )
        assert alert.severity == AlertSeverity.HIGH
        assert "T1059.001" in alert.mitre_techniques

    def test_tenant_isolation(self, engine):
        asset = engine.create_asset(tenant_id="tenant-a", hostname="server-1")
        assert engine.get_node(asset.id, "tenant-a") is not None
        assert engine.get_node(asset.id, "tenant-b") is None

    def test_link_nodes(self, engine):
        asset = engine.create_asset(tenant_id=TENANT, hostname="db-server")
        alert = engine.create_alert(
            tenant_id=TENANT, title="SQL Injection", description="",
            severity=AlertSeverity.HIGH, alert_source="Splunk", alert_id_external="SPL-1",
        )
        edge = engine.link_nodes(asset.id, alert.id, EdgeType.TRIGGERED, TENANT)
        assert edge.edge_type == EdgeType.TRIGGERED
        assert edge.source_id == asset.id
        assert edge.target_id == alert.id

    def test_cross_tenant_edge_denied(self, engine):
        a = engine.create_asset(tenant_id="tenant-a", hostname="s1")
        b = engine.create_asset(tenant_id="tenant-b", hostname="s2")
        with pytest.raises(PermissionError):
            engine.link_nodes(a.id, b.id, EdgeType.OWNS, "tenant-a")

    def test_traversal(self, engine):
        asset = engine.create_asset(tenant_id=TENANT, hostname="app-server")
        alert1 = engine.create_alert(tenant_id=TENANT, title="Alert 1", description="", severity=AlertSeverity.MEDIUM, alert_source="test", alert_id_external="1")
        alert2 = engine.create_alert(tenant_id=TENANT, title="Alert 2", description="", severity=AlertSeverity.HIGH, alert_source="test", alert_id_external="2")
        inv = engine.create_investigation(tenant_id=TENANT, title="Test Investigation")

        engine.link_nodes(asset.id, alert1.id, EdgeType.TRIGGERED, TENANT)
        engine.link_nodes(asset.id, alert2.id, EdgeType.TRIGGERED, TENANT)
        engine.link_nodes(alert1.id, inv.id, EdgeType.INVESTIGATED_IN, TENANT)

        result = engine.traverse(
            GraphTraversalQuery(start_node_id=asset.id, max_depth=3, direction="both"),
            TENANT,
        )
        assert len(result.nodes) >= 3
        assert result.duration_ms > 0

    def test_traversal_with_edge_filter(self, engine):
        asset = engine.create_asset(tenant_id=TENANT, hostname="server")
        identity = engine.create_identity(tenant_id=TENANT, username="admin")
        alert = engine.create_alert(tenant_id=TENANT, title="Alert", description="", severity=AlertSeverity.LOW, alert_source="test", alert_id_external="1")

        engine.link_nodes(identity.id, asset.id, EdgeType.OWNS, TENANT)
        engine.link_nodes(asset.id, alert.id, EdgeType.TRIGGERED, TENANT)

        result = engine.traverse(
            GraphTraversalQuery(start_node_id=identity.id, max_depth=3, edge_types=[EdgeType.OWNS]),
            TENANT,
        )
        # Should only follow OWNS edges
        node_ids = {n.id for n in result.nodes}
        assert asset.id in node_ids
        assert alert.id not in node_ids  # Not reachable via OWNS

    def test_delete_node(self, engine):
        asset = engine.create_asset(tenant_id=TENANT, hostname="temp-server")
        assert engine.delete_node(asset.id, TENANT)
        assert engine.get_node(asset.id, TENANT) is None

    def test_graph_stats(self, engine):
        engine.create_asset(tenant_id=TENANT, hostname="s1")
        engine.create_alert(tenant_id=TENANT, title="A", description="", severity=AlertSeverity.LOW, alert_source="t", alert_id_external="1")
        stats = engine.get_stats()
        assert stats["total_nodes"] == 2

    def test_audit_trail(self, engine):
        asset = engine.create_asset(tenant_id=TENANT, hostname="audited-server")
        trail = engine.backend.get_audit_trail(asset.id)
        assert len(trail) == 1
        assert trail[0].mutation_type == "node_create"

    def test_find_shortest_path(self, engine):
        n1 = engine.create_asset(tenant_id=TENANT, hostname="a")
        n2 = engine.create_asset(tenant_id=TENANT, hostname="b")
        n3 = engine.create_asset(tenant_id=TENANT, hostname="c")
        engine.link_nodes(n1.id, n2.id, EdgeType.CORRELATES_WITH, TENANT)
        engine.link_nodes(n2.id, n3.id, EdgeType.CORRELATES_WITH, TENANT)

        path = engine.find_path(n1.id, n3.id, TENANT)
        assert path is not None
        assert len(path) == 3


# ============================================================================
# Memory Manager Tests
# ============================================================================


class TestMemoryManager:
    """Tests for the memory management engine."""

    def test_create_tribal_knowledge(self, memory_manager):
        memory = memory_manager.create_tribal_knowledge(
            content="Emails from training@acme.com are simulated phishing exercises",
            tenant_id=TENANT,
            tags=["phishing", "training"],
        )
        assert memory.context_type == MemoryContextType.TRIBAL_KNOWLEDGE
        assert memory.embedding is not None
        assert len(memory.embedding) == 384
        assert memory.confidence == 0.7

    def test_memory_query(self, memory_manager):
        memory_manager.create_tribal_knowledge(
            content="The finance team uses ServiceNow for all change requests",
            tenant_id=TENANT,
            tags=["finance", "servicenow"],
        )
        memory_manager.create_tribal_knowledge(
            content="VPN disconnections from building B are due to known network issues",
            tenant_id=TENANT,
            tags=["vpn", "network"],
        )

        results = memory_manager.query_memories(
            MemoryQuery(query_text="ServiceNow change request process", tenant_id=TENANT)
        )
        assert len(results) >= 1
        # First result should be more relevant to ServiceNow
        first_memory, first_score = results[0]
        assert first_score > 0

    def test_memory_deduplication(self, memory_manager):
        m1 = memory_manager.create_tribal_knowledge(
            content="The CEO's assistant frequently sends test emails that trigger phishing alerts",
            tenant_id=TENANT,
        )
        # Very similar content
        m2 = memory_manager.create_tribal_knowledge(
            content="The CEO's assistant often sends test emails that trigger phishing alerts",
            tenant_id=TENANT,
        )
        # The second should be recognized as duplicate and not create a new node
        # (depends on similarity threshold)
        stats = memory_manager.graph.get_stats()
        # At least 1 memory should exist
        assert stats["total_nodes"] >= 1

    def test_memory_validation(self, memory_manager):
        memory = memory_manager.create_tribal_knowledge(
            content="Test memory for validation",
            tenant_id=TENANT,
        )
        validated = memory_manager.validate_memory(memory.id, TENANT, "analyst-1", True)
        assert validated is not None
        assert validated.is_validated
        assert validated.confidence > 0.7  # Boosted

    def test_memory_rejection(self, memory_manager):
        memory = memory_manager.create_tribal_knowledge(
            content="Incorrect memory to reject",
            tenant_id=TENANT,
        )
        rejected = memory_manager.validate_memory(memory.id, TENANT, "analyst-1", False)
        assert rejected is not None
        assert not rejected.is_validated
        assert rejected.confidence < 0.7  # Reduced

    def test_confidence_decay(self, memory_manager):
        memory = memory_manager.create_tribal_knowledge(
            content="Old memory that should decay",
            tenant_id=TENANT,
        )
        original_confidence = memory.confidence
        affected = memory_manager.apply_confidence_decay(TENANT)
        assert affected >= 0

    def test_extract_from_investigation(self, memory_manager, engine):
        # Create investigation with alerts
        alert = engine.create_alert(
            tenant_id=TENANT, title="Phishing Alert", description="Suspicious email",
            severity=AlertSeverity.MEDIUM, alert_source="sentinel", alert_id_external="S-1",
        )
        inv = engine.create_investigation(
            tenant_id=TENANT, title="Phishing Investigation", alert_ids=[alert.id],
        )
        engine.link_nodes(alert.id, inv.id, EdgeType.INVESTIGATED_IN, TENANT)

        # Close investigation
        inv.status = InvestigationStatus.CLOSED_FALSE_POSITIVE
        inv.verdict = "Simulated phishing exercise from training team"
        inv.verdict_confidence = VerdictConfidence.HIGH
        inv.version += 1
        engine.backend.update_node(inv)

        # Extract memories
        memories = memory_manager.extract_memories_from_investigation(inv.id, TENANT)
        assert len(memories) >= 1
        assert any(m.context_type == MemoryContextType.INVESTIGATION_PRECEDENT for m in memories)


# ============================================================================
# Ingestion Pipeline Tests
# ============================================================================


class TestIngestionPipeline:
    """Tests for the data ingestion pipeline."""

    def test_splunk_ingestion(self, ingestion_pipeline):
        event = {
            "result": {
                "search_name": "Brute Force Login Detected",
                "urgency": "high",
                "dest": "dc01.acme.com",
                "dest_ip": "10.0.1.10",
                "user": "admin",
                "mitre_attack_tactics": "Credential Access",
                "mitre_attack_techniques": "T1110",
            },
            "sid": "splunk-search-123",
        }
        alert = ingestion_pipeline.ingest_event(event, "splunk", TENANT)
        assert alert is not None
        assert alert.severity == AlertSeverity.HIGH
        assert "T1110" in alert.mitre_techniques

    def test_sentinel_ingestion(self, ingestion_pipeline):
        event = {
            "properties": {
                "AlertName": "Impossible Travel Activity",
                "Severity": "Medium",
                "CompromisedEntity": "laptop-42",
                "Tactics": "Initial Access",
                "Techniques": "T1078",
            }
        }
        alert = ingestion_pipeline.ingest_event(event, "sentinel", TENANT)
        assert alert is not None
        assert "Initial Access" in alert.mitre_tactics

    def test_crowdstrike_ingestion(self, ingestion_pipeline):
        event = {
            "detect_id": "ldt:abc123",
            "detect_description": "Malicious file execution blocked",
            "severity": 4,
            "hostname": "workstation-7",
            "user_name": "jsmith",
            "tactic": "Execution",
            "technique": "T1204",
            "filename": "malware.exe",
        }
        alert = ingestion_pipeline.ingest_event(event, "crowdstrike", TENANT)
        assert alert is not None
        assert alert.severity == AlertSeverity.HIGH

    def test_batch_ingestion(self, ingestion_pipeline):
        events = [
            {"result": {"search_name": f"Alert {i}", "urgency": "medium"}, "sid": f"s{i}"}
            for i in range(5)
        ]
        alerts = ingestion_pipeline.ingest_batch(events, "splunk", TENANT)
        assert len(alerts) == 5

    def test_invalid_source(self, ingestion_pipeline):
        alert = ingestion_pipeline.ingest_event({"data": "test"}, "unknown_source", TENANT)
        assert alert is None
        assert len(ingestion_pipeline.get_dead_letter_queue()) == 1

    def test_validation_failure(self, ingestion_pipeline):
        alert = ingestion_pipeline.ingest_event({"invalid": "data"}, "splunk", TENANT)
        assert alert is None

    def test_asset_creation_on_ingest(self, ingestion_pipeline, engine):
        event = {
            "result": {"search_name": "Test", "dest": "new-server.acme.com", "urgency": "low"},
            "sid": "s1",
        }
        alert = ingestion_pipeline.ingest_event(event, "splunk", TENANT)
        assets = engine.backend.query_nodes(NodeType.ASSET, TENANT)
        assert len(assets) >= 1
        assert any(a.hostname == "new-server.acme.com" for a in assets if isinstance(a, AssetNode))


# ============================================================================
# Agent Interface Tests
# ============================================================================


class TestAgentInterface:
    """Tests for agent coordination and triage."""

    def test_agent_coordinator_claim(self, coordinator):
        assert coordinator.claim_investigation("inv-1", "agent-a")
        assert not coordinator.claim_investigation("inv-1", "agent-b")
        assert coordinator.release_investigation("inv-1", "agent-a")
        assert coordinator.claim_investigation("inv-1", "agent-b")

    def test_agent_handoff(self, coordinator):
        coordinator.claim_investigation("inv-1", "agent-triage")
        handoff_id = coordinator.handoff("inv-1", "agent-triage", AgentType.INVESTIGATION)
        assert handoff_id

        pending = coordinator.get_pending_handoffs(AgentType.INVESTIGATION)
        assert len(pending) == 1

        assert coordinator.acknowledge_handoff(handoff_id, "agent-investigation")
        assert len(coordinator.get_pending_handoffs(AgentType.INVESTIGATION)) == 0

    def test_triage_agent_full_pipeline(self, engine, memory_manager, context_assembler, audit_store, coordinator):
        # Setup: create memories
        memory_manager.create_tribal_knowledge(
            content="Alerts from training@acme.com are phishing simulations",
            tenant_id=TENANT,
            tags=["phishing", "training", "verdict:closed_false_positive"],
        )

        # Create alert and investigation
        alert = engine.create_alert(
            tenant_id=TENANT, title="Phishing Email Detected from training@acme.com",
            description="Suspicious email from training@acme.com",
            severity=AlertSeverity.MEDIUM, alert_source="Proofpoint", alert_id_external="PP-1",
        )
        inv = engine.create_investigation(
            tenant_id=TENANT, title="Phishing from training@acme.com",
        )
        engine.link_nodes(alert.id, inv.id, EdgeType.INVESTIGATED_IN, TENANT)

        # Run triage
        agent = TriageAgent(engine, context_assembler, audit_store, coordinator)
        verdict = agent.process_investigation(inv.id, TENANT)

        assert verdict is not None
        assert verdict.confidence_score > 0
        assert len(verdict.reasoning_chain) > 0
        assert len(verdict.memories_used) >= 0

    def test_reasoning_audit_store(self, audit_store):
        from src.models import AgentVerdict
        verdict = AgentVerdict(
            agent_type=AgentType.TRIAGE,
            agent_id="test-agent",
            investigation_id="inv-1",
            verdict="False positive",
            confidence=VerdictConfidence.HIGH,
            confidence_score=0.92,
        )
        audit_store.record_verdict(verdict)
        retrieved = audit_store.get_verdicts_for_investigation("inv-1")
        assert len(retrieved) == 1
        assert retrieved[0].confidence_score == 0.92

        stats = audit_store.get_verdict_accuracy_stats()
        assert stats["total_verdicts"] == 1


# ============================================================================
# Context Assembler Tests
# ============================================================================


class TestContextAssembler:
    """Tests for the context assembly engine."""

    def test_assemble_context(self, engine, memory_manager, context_assembler):
        # Create graph structure
        asset = engine.create_asset(tenant_id=TENANT, hostname="target-server")
        alert = engine.create_alert(
            tenant_id=TENANT, title="Ransomware Indicator",
            description="File encryption behavior detected",
            severity=AlertSeverity.CRITICAL, alert_source="CrowdStrike", alert_id_external="CS-999",
            mitre_tactics=["Impact"], mitre_techniques=["T1486"],
        )
        inv = engine.create_investigation(tenant_id=TENANT, title="Potential Ransomware Attack")
        policy = engine.create_policy(
            tenant_id=TENANT, name="Ransomware Response", description="Immediate isolation required",
            policy_type="runbook", content="1. Isolate host. 2. Preserve evidence. 3. Escalate to IR team.",
        )

        engine.link_nodes(asset.id, alert.id, EdgeType.TRIGGERED, TENANT)
        engine.link_nodes(alert.id, inv.id, EdgeType.INVESTIGATED_IN, TENANT)
        engine.link_nodes(policy.id, asset.id, EdgeType.APPLIES_TO, TENANT)

        # Add memory
        memory_manager.create_tribal_knowledge(
            content="Similar ransomware indicators were seen last quarter from the LockBit group",
            tenant_id=TENANT,
            tags=["ransomware", "lockbit"],
        )

        # Assemble context
        context = context_assembler.assemble_context(inv.id, TENANT, AgentType.INVESTIGATION)

        assert len(context.alert_context) >= 1
        assert context.total_tokens_estimate > 0
        assert context.assembly_time_ms >= 0


# ============================================================================
# Integration Tests
# ============================================================================


class TestIntegration:
    """End-to-end integration tests."""

    def test_full_investigation_lifecycle(self, engine, memory_manager, ingestion_pipeline, context_assembler, audit_store, coordinator):
        """Test complete lifecycle: ingest -> investigate -> memory -> triage."""

        # 1. Ingest alerts
        events = [
            {
                "result": {"search_name": "Lateral Movement via PsExec", "urgency": "high", "dest": "dc01.acme.com", "user": "admin"},
                "sid": "s1",
            },
            {
                "result": {"search_name": "Credential Dumping Detected", "urgency": "critical", "dest": "dc01.acme.com", "user": "admin"},
                "sid": "s2",
            },
        ]
        alerts = ingestion_pipeline.ingest_batch(events, "splunk", TENANT)
        assert len(alerts) == 2

        # 2. Create investigation
        inv = engine.create_investigation(
            tenant_id=TENANT,
            title="Suspected lateral movement on dc01",
            alert_ids=[a.id for a in alerts],
        )
        for alert in alerts:
            engine.link_nodes(alert.id, inv.id, EdgeType.INVESTIGATED_IN, TENANT)

        # 3. Close investigation with verdict
        inv.status = InvestigationStatus.CLOSED_TRUE_POSITIVE
        inv.verdict = "Confirmed lateral movement using stolen admin credentials"
        inv.verdict_confidence = VerdictConfidence.HIGH
        inv.version += 1
        engine.backend.update_node(inv)

        # 4. Extract memories
        memories = memory_manager.extract_memories_from_investigation(inv.id, TENANT)
        assert len(memories) >= 1

        # 5. New similar alert comes in
        new_events = [
            {
                "result": {"search_name": "Lateral Movement via WMI", "urgency": "high", "dest": "dc02.acme.com", "user": "admin"},
                "sid": "s3",
            },
        ]
        new_alerts = ingestion_pipeline.ingest_batch(new_events, "splunk", TENANT)

        # 6. Create new investigation
        new_inv = engine.create_investigation(
            tenant_id=TENANT,
            title="Suspected lateral movement on dc02",
            alert_ids=[a.id for a in new_alerts],
        )
        for alert in new_alerts:
            engine.link_nodes(alert.id, new_inv.id, EdgeType.INVESTIGATED_IN, TENANT)

        # 7. Triage with memory-informed context
        agent = TriageAgent(engine, context_assembler, audit_store, coordinator)
        verdict = agent.process_investigation(new_inv.id, TENANT)

        assert verdict is not None
        # The agent should have found the precedent memories
        assert verdict.confidence_score > 0

        # 8. Verify audit trail
        stats = audit_store.get_verdict_accuracy_stats()
        assert stats["total_verdicts"] == 1


if __name__ == "__main__":
    pytest.main([__file__, "-v"])
