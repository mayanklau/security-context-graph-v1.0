"""FastAPI application for the Security Context Graph Platform.

Provides REST API endpoints for graph operations, memory management,
alert ingestion, agent coordination, and platform administration.
"""

from __future__ import annotations

import time
import logging
from contextlib import asynccontextmanager
from typing import Any, Optional

from fastapi import FastAPI, HTTPException, Depends, Query, Header
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field

from src.config import get_config, PlatformConfig
from src.models import (
    AgentType,
    AlertSeverity,
    EdgeType,
    GraphTraversalQuery,
    HealthResponse,
    InvestigationStatus,
    MemoryContextType,
    MemoryQuery,
    NodeType,
    VerdictConfidence,
)
from src.core.graph_engine import SecurityContextGraphEngine, InMemoryGraphBackend
from src.memory.memory_manager import MemoryManager, EmbeddingEngine
from src.ingestion.pipeline import IngestionPipeline
from src.agents.agent_interface import (
    ContextAssembler,
    ReasoningAuditStore,
    AgentCoordinator,
    TriageAgent,
)

logger = logging.getLogger(__name__)

# ============================================================================
# Application State
# ============================================================================

_start_time = time.time()
_graph_engine: Optional[SecurityContextGraphEngine] = None
_memory_manager: Optional[MemoryManager] = None
_ingestion_pipeline: Optional[IngestionPipeline] = None
_context_assembler: Optional[ContextAssembler] = None
_audit_store: Optional[ReasoningAuditStore] = None
_coordinator: Optional[AgentCoordinator] = None


def _init_services() -> None:
    global _graph_engine, _memory_manager, _ingestion_pipeline
    global _context_assembler, _audit_store, _coordinator

    backend = InMemoryGraphBackend()
    _graph_engine = SecurityContextGraphEngine(backend)
    embedding_engine = EmbeddingEngine()
    _memory_manager = MemoryManager(_graph_engine, embedding_engine)
    _ingestion_pipeline = IngestionPipeline(_graph_engine)
    _audit_store = ReasoningAuditStore()
    _coordinator = AgentCoordinator()
    _context_assembler = ContextAssembler(_graph_engine, _memory_manager)
    logger.info("All platform services initialized")


@asynccontextmanager
async def lifespan(app: FastAPI):
    _init_services()
    yield
    logger.info("Platform shutting down")


# ============================================================================
# FastAPI App
# ============================================================================

app = FastAPI(
    title="Security Context Graph Platform",
    description="Agentic AI Platform for Security Operations - powered by the Security Context Graph",
    version="1.0.0",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


# ============================================================================
# Dependencies
# ============================================================================

def get_tenant_id(x_tenant_id: str = Header(default="default")) -> str:
    return x_tenant_id


# ============================================================================
# Request/Response Models
# ============================================================================

class CreateAlertRequest(BaseModel):
    title: str
    description: str = ""
    severity: AlertSeverity = AlertSeverity.MEDIUM
    alert_source: str = "manual"
    mitre_tactics: list[str] = Field(default_factory=list)
    mitre_techniques: list[str] = Field(default_factory=list)


class CreateInvestigationRequest(BaseModel):
    title: str
    description: str = ""
    alert_ids: list[str] = Field(default_factory=list)


class CloseInvestigationRequest(BaseModel):
    status: InvestigationStatus
    verdict: str
    verdict_confidence: VerdictConfidence = VerdictConfidence.MEDIUM


class CreateMemoryRequest(BaseModel):
    content: str
    context_type: MemoryContextType = MemoryContextType.TRIBAL_KNOWLEDGE
    tags: list[str] = Field(default_factory=list)


class IngestEventRequest(BaseModel):
    source: str
    events: list[dict[str, Any]]


class MemoryQueryRequest(BaseModel):
    query_text: str
    context_types: list[MemoryContextType] = Field(default_factory=list)
    min_confidence: float = 0.3
    max_results: int = 20


class TraversalRequest(BaseModel):
    start_node_id: str
    edge_types: list[EdgeType] = Field(default_factory=list)
    max_depth: int = 3
    direction: str = "both"
    node_type_filter: list[NodeType] = Field(default_factory=list)


class TriageRequest(BaseModel):
    investigation_id: str


class LinkNodesRequest(BaseModel):
    source_id: str
    target_id: str
    edge_type: EdgeType
    weight: float = 1.0


class ValidateMemoryRequest(BaseModel):
    approved: bool
    validated_by: str


# ============================================================================
# Health & Stats
# ============================================================================

@app.get("/health", response_model=HealthResponse)
async def health_check():
    return HealthResponse(
        uptime_seconds=time.time() - _start_time,
        graph_db="in-memory",
        redis="not_configured",
        kafka="not_configured",
    )


@app.get("/stats")
async def platform_stats():
    return {
        "graph": _graph_engine.get_stats() if _graph_engine else {},
        "ingestion": _ingestion_pipeline.get_stats() if _ingestion_pipeline else {},
        "audit": _audit_store.get_verdict_accuracy_stats() if _audit_store else {},
    }


# ============================================================================
# Graph Operations
# ============================================================================

@app.post("/api/v1/alerts", status_code=201)
async def create_alert(req: CreateAlertRequest, tenant_id: str = Depends(get_tenant_id)):
    alert = _graph_engine.create_alert(
        tenant_id=tenant_id,
        title=req.title,
        description=req.description,
        severity=req.severity,
        alert_source=req.alert_source,
        alert_id_external=f"manual-{time.time_ns()}",
        mitre_tactics=req.mitre_tactics,
        mitre_techniques=req.mitre_techniques,
    )
    return alert.model_dump()


@app.post("/api/v1/investigations", status_code=201)
async def create_investigation(req: CreateInvestigationRequest, tenant_id: str = Depends(get_tenant_id)):
    investigation = _graph_engine.create_investigation(
        tenant_id=tenant_id,
        title=req.title,
        description=req.description,
        alert_ids=req.alert_ids,
    )
    # Link alerts to investigation
    for alert_id in req.alert_ids:
        try:
            _graph_engine.link_nodes(
                source_id=alert_id,
                target_id=investigation.id,
                edge_type=EdgeType.INVESTIGATED_IN,
                tenant_id=tenant_id,
            )
        except ValueError:
            pass
    return investigation.model_dump()


@app.post("/api/v1/investigations/{investigation_id}/close")
async def close_investigation(
    investigation_id: str,
    req: CloseInvestigationRequest,
    tenant_id: str = Depends(get_tenant_id),
):
    investigation = _graph_engine.get_node(investigation_id, tenant_id)
    if not investigation:
        raise HTTPException(status_code=404, detail="Investigation not found")
    from src.models import InvestigationNode
    if not isinstance(investigation, InvestigationNode):
        raise HTTPException(status_code=400, detail="Node is not an investigation")

    investigation.status = req.status
    investigation.verdict = req.verdict
    investigation.verdict_confidence = req.verdict_confidence
    from datetime import datetime, timezone
    investigation.closed_at = datetime.now(timezone.utc)
    investigation.version += 1
    _graph_engine.backend.update_node(investigation)

    # Trigger memory extraction
    memories = _memory_manager.extract_memories_from_investigation(investigation_id, tenant_id)

    return {
        "investigation": investigation.model_dump(),
        "memories_extracted": len(memories),
    }


@app.get("/api/v1/investigations/{investigation_id}/context")
async def get_investigation_context(
    investigation_id: str,
    tenant_id: str = Depends(get_tenant_id),
):
    context = _graph_engine.get_investigation_context(investigation_id, tenant_id)
    if not context:
        raise HTTPException(status_code=404, detail="Investigation not found")
    return context


@app.get("/api/v1/nodes/{node_id}")
async def get_node(node_id: str, tenant_id: str = Depends(get_tenant_id)):
    node = _graph_engine.get_node(node_id, tenant_id)
    if not node:
        raise HTTPException(status_code=404, detail="Node not found")
    return node.model_dump()


@app.delete("/api/v1/nodes/{node_id}")
async def delete_node(node_id: str, tenant_id: str = Depends(get_tenant_id)):
    if not _graph_engine.delete_node(node_id, tenant_id):
        raise HTTPException(status_code=404, detail="Node not found")
    return {"deleted": True}


@app.post("/api/v1/edges")
async def create_edge(req: LinkNodesRequest, tenant_id: str = Depends(get_tenant_id)):
    try:
        edge = _graph_engine.link_nodes(
            source_id=req.source_id,
            target_id=req.target_id,
            edge_type=req.edge_type,
            tenant_id=tenant_id,
            weight=req.weight,
        )
        return edge.model_dump()
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))


@app.post("/api/v1/graph/traverse")
async def traverse_graph(req: TraversalRequest, tenant_id: str = Depends(get_tenant_id)):
    query = GraphTraversalQuery(
        start_node_id=req.start_node_id,
        edge_types=req.edge_types,
        max_depth=req.max_depth,
        direction=req.direction,
        node_type_filter=req.node_type_filter,
    )
    result = _graph_engine.traverse(query, tenant_id)
    return {
        "nodes": [n.model_dump() for n in result.nodes],
        "edges": [e.model_dump() for e in result.edges],
        "paths": result.paths,
        "depth_reached": result.depth_reached,
        "duration_ms": result.duration_ms,
        "truncated": result.truncated,
    }


# ============================================================================
# Memory Operations
# ============================================================================

@app.post("/api/v1/memories", status_code=201)
async def create_memory(req: CreateMemoryRequest, tenant_id: str = Depends(get_tenant_id)):
    memory = _memory_manager.create_tribal_knowledge(
        content=req.content,
        tenant_id=tenant_id,
        tags=req.tags,
    )
    return memory.model_dump()


@app.post("/api/v1/memories/query")
async def query_memories(req: MemoryQueryRequest, tenant_id: str = Depends(get_tenant_id)):
    results = _memory_manager.query_memories(
        MemoryQuery(
            query_text=req.query_text,
            context_types=req.context_types,
            min_confidence=req.min_confidence,
            max_results=req.max_results,
            tenant_id=tenant_id,
        )
    )
    return [
        {"memory": m.model_dump(), "relevance_score": round(score, 4)}
        for m, score in results
    ]


@app.post("/api/v1/memories/{memory_id}/validate")
async def validate_memory(
    memory_id: str,
    req: ValidateMemoryRequest,
    tenant_id: str = Depends(get_tenant_id),
):
    memory = _memory_manager.validate_memory(memory_id, tenant_id, req.validated_by, req.approved)
    if not memory:
        raise HTTPException(status_code=404, detail="Memory not found")
    return memory.model_dump()


@app.post("/api/v1/memories/detect-conflicts")
async def detect_memory_conflicts(tenant_id: str = Depends(get_tenant_id)):
    conflicts = _memory_manager.detect_conflicts(tenant_id)
    return [
        {
            "memory_a": m1.model_dump(),
            "memory_b": m2.model_dump(),
            "similarity": round(sim, 4),
        }
        for m1, m2, sim in conflicts
    ]


@app.post("/api/v1/memories/apply-decay")
async def apply_memory_decay(tenant_id: str = Depends(get_tenant_id)):
    affected = _memory_manager.apply_confidence_decay(tenant_id)
    return {"memories_affected": affected}


# ============================================================================
# Ingestion
# ============================================================================

@app.post("/api/v1/ingest")
async def ingest_events(req: IngestEventRequest, tenant_id: str = Depends(get_tenant_id)):
    alerts = _ingestion_pipeline.ingest_batch(req.events, req.source, tenant_id)
    return {
        "ingested": len(alerts),
        "total": len(req.events),
        "alert_ids": [a.id for a in alerts],
    }


@app.get("/api/v1/ingest/dead-letter-queue")
async def get_dead_letter_queue():
    return _ingestion_pipeline.get_dead_letter_queue()


# ============================================================================
# Agent Operations
# ============================================================================

@app.post("/api/v1/agents/triage")
async def run_triage(req: TriageRequest, tenant_id: str = Depends(get_tenant_id)):
    agent = TriageAgent(_graph_engine, _context_assembler, _audit_store, _coordinator)
    verdict = agent.process_investigation(req.investigation_id, tenant_id)
    if not verdict:
        raise HTTPException(status_code=409, detail="Investigation could not be claimed or processed")
    return verdict.model_dump()


@app.get("/api/v1/agents/verdicts/{investigation_id}")
async def get_verdicts(investigation_id: str):
    verdicts = _audit_store.get_verdicts_for_investigation(investigation_id)
    return [v.model_dump() for v in verdicts]


@app.get("/api/v1/agents/stats")
async def get_agent_stats():
    return _audit_store.get_verdict_accuracy_stats()


# ============================================================================
# Audit Trail
# ============================================================================

@app.get("/api/v1/audit/{entity_id}")
async def get_audit_trail(entity_id: str, limit: int = Query(default=50, le=500)):
    trail = _graph_engine.backend.get_audit_trail(entity_id, limit)
    return [
        {
            "mutation_id": m.mutation_id,
            "type": m.mutation_type,
            "entity_id": m.entity_id,
            "timestamp": m.timestamp.isoformat(),
            "actor": m.actor,
        }
        for m in trail
    ]
