"""Domain models for the Security Context Graph.

Defines all node types, edge types, memory structures, and supporting
data models used throughout the platform.
"""

from __future__ import annotations

import uuid
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Optional

from pydantic import BaseModel, Field, field_validator


# ============================================================================
# Enums
# ============================================================================


class NodeType(str, Enum):
    """All supported node types in the Security Context Graph."""

    ASSET = "asset"
    IDENTITY = "identity"
    ALERT = "alert"
    INVESTIGATION = "investigation"
    POLICY = "policy"
    MEMORY = "memory"
    THREAT_INTEL = "threat_intel"
    INTEGRATION = "integration"


class EdgeType(str, Enum):
    """All supported edge types in the Security Context Graph."""

    OWNS = "OWNS"
    TRIGGERED = "TRIGGERED"
    CORRELATES_WITH = "CORRELATES_WITH"
    INVESTIGATED_IN = "INVESTIGATED_IN"
    REMEMBERS = "REMEMBERS"
    APPLIES_TO = "APPLIES_TO"
    MATCHES = "MATCHES"
    SIMILAR_TO = "SIMILAR_TO"
    CONTRADICTS = "CONTRADICTS"
    SUPERSEDES = "SUPERSEDES"


class MemoryContextType(str, Enum):
    """Types of operational context a memory can represent."""

    TRIBAL_KNOWLEDGE = "tribal_knowledge"
    INVESTIGATION_PRECEDENT = "investigation_precedent"
    POLICY_DIRECTIVE = "policy_directive"
    OWNERSHIP_CONTEXT = "ownership_context"
    THREAT_PATTERN = "threat_pattern"


class AlertSeverity(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFORMATIONAL = "informational"


class InvestigationStatus(str, Enum):
    OPEN = "open"
    IN_PROGRESS = "in_progress"
    PENDING_REVIEW = "pending_review"
    CLOSED_TRUE_POSITIVE = "closed_true_positive"
    CLOSED_FALSE_POSITIVE = "closed_false_positive"
    CLOSED_BENIGN = "closed_benign"
    ESCALATED = "escalated"


class VerdictConfidence(str, Enum):
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INSUFFICIENT_DATA = "insufficient_data"


class AgentType(str, Enum):
    TRIAGE = "triage"
    DETECTION = "detection"
    THREAT_INTEL = "threat_intel"
    INVESTIGATION = "investigation"
    RESPONSE = "response"
    MEMORY = "memory"


# ============================================================================
# Base Models
# ============================================================================


def _uuid() -> str:
    return str(uuid.uuid4())


def _now() -> datetime:
    return datetime.now(timezone.utc)


class SCGBaseModel(BaseModel):
    """Base model with common fields for all SCG entities."""

    model_config = {"from_attributes": True, "populate_by_name": True}


class NodeBase(SCGBaseModel):
    """Base model for all graph nodes."""

    id: str = Field(default_factory=_uuid, description="Unique node identifier")
    node_type: NodeType
    tenant_id: str = Field(..., description="Tenant isolation key")
    created_at: datetime = Field(default_factory=_now)
    updated_at: datetime = Field(default_factory=_now)
    metadata: dict[str, Any] = Field(default_factory=dict)
    tags: list[str] = Field(default_factory=list)
    version: int = Field(default=1, description="Optimistic concurrency version")


class EdgeBase(SCGBaseModel):
    """Base model for all graph edges."""

    id: str = Field(default_factory=_uuid)
    edge_type: EdgeType
    source_id: str
    target_id: str
    tenant_id: str
    weight: float = Field(default=1.0, ge=0.0, le=1.0)
    created_at: datetime = Field(default_factory=_now)
    metadata: dict[str, Any] = Field(default_factory=dict)


# ============================================================================
# Node Models
# ============================================================================


class AssetNode(NodeBase):
    """Represents a host, endpoint, server, or cloud resource."""

    node_type: NodeType = NodeType.ASSET
    hostname: str
    ip_addresses: list[str] = Field(default_factory=list)
    os: Optional[str] = None
    criticality: AlertSeverity = AlertSeverity.MEDIUM
    owner_identity_id: Optional[str] = None
    business_unit: Optional[str] = None
    cloud_provider: Optional[str] = None
    cloud_resource_id: Optional[str] = None
    last_seen: datetime = Field(default_factory=_now)
    is_active: bool = True


class IdentityNode(NodeBase):
    """Represents a user, service account, or API key."""

    node_type: NodeType = NodeType.IDENTITY
    username: str
    email: Optional[str] = None
    identity_type: str = "user"  # user, service_account, api_key
    department: Optional[str] = None
    role: Optional[str] = None
    access_level: str = "standard"
    risk_score: float = Field(default=0.0, ge=0.0, le=100.0)
    provider: Optional[str] = None  # okta, entra_id, ping
    is_active: bool = True
    last_login: Optional[datetime] = None


class AlertNode(NodeBase):
    """Represents a SIEM alert, EDR detection, or cloud security finding."""

    node_type: NodeType = NodeType.ALERT
    alert_source: str  # splunk, sentinel, crowdstrike, etc.
    alert_id_external: str  # ID from the source system
    title: str
    description: str
    severity: AlertSeverity
    raw_payload: dict[str, Any] = Field(default_factory=dict)
    mitre_tactics: list[str] = Field(default_factory=list)
    mitre_techniques: list[str] = Field(default_factory=list)
    affected_asset_ids: list[str] = Field(default_factory=list)
    affected_identity_ids: list[str] = Field(default_factory=list)
    triggered_at: datetime = Field(default_factory=_now)
    is_processed: bool = False
    ocsf_category: Optional[str] = None


class InvestigationNode(NodeBase):
    """Represents a grouped set of alerts forming an incident thread."""

    node_type: NodeType = NodeType.INVESTIGATION
    title: str
    description: str = ""
    status: InvestigationStatus = InvestigationStatus.OPEN
    assignee_id: Optional[str] = None
    verdict: Optional[str] = None
    verdict_confidence: Optional[VerdictConfidence] = None
    alert_ids: list[str] = Field(default_factory=list)
    evidence_chain: list[dict[str, Any]] = Field(default_factory=list)
    timeline: list[dict[str, Any]] = Field(default_factory=list)
    started_at: datetime = Field(default_factory=_now)
    closed_at: Optional[datetime] = None
    mean_time_to_triage: Optional[float] = None  # seconds
    mean_time_to_resolve: Optional[float] = None  # seconds


class PolicyNode(NodeBase):
    """Represents a security policy, runbook, or escalation procedure."""

    node_type: NodeType = NodeType.POLICY
    name: str
    description: str
    policy_type: str  # runbook, escalation, compliance, exception
    content: str  # The actual policy text/instructions
    version_label: str = "1.0"
    effective_date: datetime = Field(default_factory=_now)
    expiry_date: Optional[datetime] = None
    scope: list[str] = Field(default_factory=list)  # business units, asset groups
    approval_chain: list[str] = Field(default_factory=list)
    is_active: bool = True


class MemoryNode(NodeBase):
    """An atomic unit of operational context extracted from SOC activities.

    Memories are the core building block of the Security Context Graph.
    They capture the 'why' behind security data - the operational context
    that transforms raw signals into actionable intelligence.
    """

    node_type: NodeType = NodeType.MEMORY
    content: str = Field(..., description="Natural language description of the operational context")
    embedding: Optional[list[float]] = Field(default=None, description="Vector embedding of content")
    context_type: MemoryContextType
    confidence: float = Field(default=0.5, ge=0.0, le=1.0)
    source_chain: list[SourceReference] = Field(default_factory=list)
    expires_at: Optional[datetime] = None
    usage_count: int = Field(default=0, ge=0)
    corroboration_score: float = Field(default=0.0, ge=0.0)
    corroborating_sources: list[str] = Field(default_factory=list)
    is_validated: bool = False
    validated_by: Optional[str] = None
    validated_at: Optional[datetime] = None
    last_used_at: Optional[datetime] = None
    decay_rate: float = Field(default=0.01, ge=0.0, le=1.0)

    @field_validator("confidence")
    @classmethod
    def validate_confidence(cls, v: float) -> float:
        return round(min(max(v, 0.0), 1.0), 4)


class ThreatIntelNode(NodeBase):
    """Represents IOCs, TTPs, and threat actor profiles."""

    node_type: NodeType = NodeType.THREAT_INTEL
    intel_type: str  # ioc, ttp, threat_actor
    value: str  # The actual IOC value, TTP ID, or actor name
    source_feed: str
    confidence: float = Field(default=0.5, ge=0.0, le=1.0)
    first_seen: datetime = Field(default_factory=_now)
    last_seen: datetime = Field(default_factory=_now)
    tlp_level: str = "amber"  # white, green, amber, red
    related_campaigns: list[str] = Field(default_factory=list)
    mitre_mappings: list[str] = Field(default_factory=list)


class IntegrationNode(NodeBase):
    """Represents a connected tool (SIEM, SOAR, EDR, ticketing)."""

    node_type: NodeType = NodeType.INTEGRATION
    name: str
    integration_type: str  # siem, edr, soar, ticketing, identity, collaboration
    api_endpoint: str
    auth_method: str  # api_key, oauth2, basic, certificate
    data_schema: Optional[str] = None
    sync_frequency_seconds: int = 60
    is_healthy: bool = True
    last_sync: Optional[datetime] = None
    error_count: int = 0


# ============================================================================
# Supporting Models
# ============================================================================


class SourceReference(SCGBaseModel):
    """Tracks the provenance of a memory back to its source data."""

    source_type: str  # slack_message, ticket, investigation, document, manual
    source_id: str
    source_system: str  # slack, jira, servicenow, confluence, manual
    extracted_at: datetime = Field(default_factory=_now)
    extractor_version: str = "1.0.0"
    confidence: float = Field(default=1.0, ge=0.0, le=1.0)


class GraphTraversalQuery(SCGBaseModel):
    """Structured query for graph traversal operations."""

    start_node_id: str
    edge_types: list[EdgeType] = Field(default_factory=list)
    max_depth: int = Field(default=3, ge=1, le=10)
    direction: str = "outgoing"  # outgoing, incoming, both
    node_type_filter: list[NodeType] = Field(default_factory=list)
    min_edge_weight: float = Field(default=0.0, ge=0.0, le=1.0)
    limit: int = Field(default=100, ge=1, le=1000)
    include_metadata: bool = True
    timeout_ms: int = Field(default=5000, ge=100, le=30000)


class MemoryQuery(SCGBaseModel):
    """Query for retrieving relevant memories."""

    query_text: str
    context_types: list[MemoryContextType] = Field(default_factory=list)
    min_confidence: float = Field(default=0.3, ge=0.0, le=1.0)
    max_results: int = Field(default=20, ge=1, le=100)
    include_expired: bool = False
    tenant_id: str = ""
    related_node_ids: list[str] = Field(default_factory=list)
    recency_weight: float = Field(default=0.3, ge=0.0, le=1.0)
    relevance_weight: float = Field(default=0.7, ge=0.0, le=1.0)


class AgentVerdict(SCGBaseModel):
    """Verdict produced by an AI agent with full attribution."""

    verdict_id: str = Field(default_factory=_uuid)
    agent_type: AgentType
    agent_id: str
    investigation_id: str
    verdict: str
    confidence: VerdictConfidence
    confidence_score: float = Field(ge=0.0, le=1.0)
    reasoning_chain: list[ReasoningStep] = Field(default_factory=list)
    memories_used: list[str] = Field(default_factory=list)
    graph_paths_traversed: list[str] = Field(default_factory=list)
    evidence_gaps: list[str] = Field(default_factory=list)
    created_at: datetime = Field(default_factory=_now)
    is_final: bool = False
    human_override: Optional[str] = None


class ReasoningStep(SCGBaseModel):
    """A single step in an agent's reasoning chain."""

    step_number: int
    action: str  # query_graph, retrieve_memory, analyze_alert, etc.
    input_summary: str
    output_summary: str
    memory_ids_referenced: list[str] = Field(default_factory=list)
    confidence_delta: float = 0.0
    duration_ms: int = 0


class ContextWindow(SCGBaseModel):
    """Assembled context window for an agent's reasoning."""

    investigation_id: str
    alert_context: list[dict[str, Any]] = Field(default_factory=list)
    relevant_memories: list[MemoryNode] = Field(default_factory=list)
    related_investigations: list[dict[str, Any]] = Field(default_factory=list)
    applicable_policies: list[dict[str, Any]] = Field(default_factory=list)
    threat_intel_matches: list[dict[str, Any]] = Field(default_factory=list)
    asset_context: list[dict[str, Any]] = Field(default_factory=list)
    identity_context: list[dict[str, Any]] = Field(default_factory=list)
    total_tokens_estimate: int = 0
    assembly_time_ms: int = 0


# ============================================================================
# API Models
# ============================================================================


class HealthResponse(SCGBaseModel):
    status: str = "healthy"
    version: str = "1.0.0"
    graph_db: str = "connected"
    redis: str = "connected"
    kafka: str = "connected"
    uptime_seconds: float = 0.0


class PaginatedResponse(SCGBaseModel):
    items: list[Any]
    total: int
    page: int
    page_size: int
    has_next: bool


class ErrorResponse(SCGBaseModel):
    error: str
    detail: str
    request_id: Optional[str] = None
    timestamp: datetime = Field(default_factory=_now)


# Fix forward reference
MemoryNode.model_rebuild()
AgentVerdict.model_rebuild()
