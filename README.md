# Security Context Graph Platform

**The data-first foundation for AI SOC agents.**

The Security Context Graph (SCG) is a purpose-built data platform that restructures SOC knowledge into a traversable, AI-optimized graph of operational memories. It addresses the core reason AI SOC agents fail: they are fed data structured for human consumption, not machine reasoning.

## Architecture

```
┌──────────────────────────────────────────────────────────────────┐
│                        AGENT LAYER                               │
│  ┌──────────┐ ┌───────────┐ ┌──────────┐ ┌──────────────────┐  │
│  │  Triage   │ │ Detection │ │ Response │ │ Threat Intel      │  │
│  │  Agent    │ │ Agent     │ │ Agent    │ │ Agent             │  │
│  └────┬─────┘ └─────┬─────┘ └────┬─────┘ └────────┬─────────┘  │
│       └──────────────┴────────────┴────────────────┘             │
│                          │                                       │
│              ┌───────────▼───────────┐                           │
│              │   Agent Interface     │                           │
│              │   + Context Assembler │                           │
│              └───────────┬───────────┘                           │
├──────────────────────────┼───────────────────────────────────────┤
│                 GRAPH ENGINE LAYER                                │
│              ┌───────────▼───────────┐                           │
│              │  Security Context     │                           │
│              │  Graph Engine         │                           │
│              │  ┌─────────────────┐  │                           │
│              │  │  Memory Manager │  │                           │
│              │  └─────────────────┘  │                           │
│              └───────────┬───────────┘                           │
├──────────────────────────┼───────────────────────────────────────┤
│                INGESTION LAYER                                    │
│  ┌──────────┐ ┌──────────┐ ┌────────────┐ ┌──────────────────┐  │
│  │  Splunk  │ │ Sentinel │ │CrowdStrike │ │ Custom Connector │  │
│  └──────────┘ └──────────┘ └────────────┘ └──────────────────┘  │
│              ↓ OCSF Normalization ↓                               │
└──────────────────────────────────────────────────────────────────┘
```

## Quick Start

### Option 1: Local Development (No Docker)

```bash
# Install dependencies
pip install -e ".[dev]"

# Run the API server
uvicorn src.api.app:app --reload --port 8000

# Run tests
pytest tests/ -v
```

### Option 2: Docker Compose (Full Stack)

```bash
# Copy environment config
cp .env.example .env

# Start all services
docker compose up -d

# API available at http://localhost:8000
# Neo4j Browser at http://localhost:7474
# Grafana at http://localhost:3000
```

## API Reference

### Health & Stats
```
GET  /health              - Platform health check
GET  /stats               - Platform statistics
```

### Graph Operations
```
POST /api/v1/alerts                              - Create alert
POST /api/v1/investigations                      - Create investigation
POST /api/v1/investigations/{id}/close           - Close with verdict
GET  /api/v1/investigations/{id}/context         - Get full context
GET  /api/v1/nodes/{id}                          - Get node by ID
DELETE /api/v1/nodes/{id}                        - Delete node
POST /api/v1/edges                               - Link two nodes
POST /api/v1/graph/traverse                      - Multi-hop traversal
```

### Memory Operations
```
POST /api/v1/memories                    - Create tribal knowledge memory
POST /api/v1/memories/query              - Semantic memory search
POST /api/v1/memories/{id}/validate      - Human-in-the-loop validation
POST /api/v1/memories/detect-conflicts   - Find conflicting memories
POST /api/v1/memories/apply-decay        - Apply confidence decay
```

### Ingestion
```
POST /api/v1/ingest                - Ingest events from connectors
GET  /api/v1/ingest/dead-letter-queue  - View failed events
```

### Agent Operations
```
POST /api/v1/agents/triage               - Run triage agent
GET  /api/v1/agents/verdicts/{id}        - Get verdicts for investigation
GET  /api/v1/agents/stats                - Agent performance stats
```

### Audit
```
GET  /api/v1/audit/{entity_id}           - Audit trail for any entity
```

## Core Concepts

### Security Context Graph
A directed, labeled property graph where nodes represent security entities (assets, identities, alerts, investigations, policies, memories, threat intel) and edges encode contextual relationships.

### Memories
The atomic building block of the SCG. Each memory captures operational context ("the why") with:
- **Content**: Natural language description + vector embedding
- **Confidence**: Score with time-based decay and corroboration boosting
- **Provenance**: Full chain from source data to memory creation
- **Lifecycle**: Extraction → Deduplication → Validation → Usage → Decay

### Agent Architecture
Multi-agent system with specialized agents (Triage, Detection, Response, Threat Intel) that query the graph through the Context Assembler. Every verdict includes a full reasoning chain with memory attribution.

## Project Structure

```
├── src/
│   ├── api/
│   │   └── app.py               # FastAPI endpoints
│   ├── core/
│   │   └── graph_engine.py      # Graph engine + backend
│   ├── models/
│   │   └── __init__.py          # All data models
│   ├── memory/
│   │   └── memory_manager.py    # Memory lifecycle management
│   ├── ingestion/
│   │   └── pipeline.py          # Data ingestion + OCSF normalization
│   ├── agents/
│   │   └── agent_interface.py   # Agent layer + context assembly
│   └── config.py                # Platform configuration
├── tests/
│   └── test_platform.py         # Comprehensive test suite
├── docs/
│   └── SCG_PRD_v1.0.docx       # Product Requirements Document
├── config/
│   └── prometheus.yml           # Monitoring config
├── Dockerfile                   # Multi-stage build
├── docker-compose.yml           # Full stack deployment
├── pyproject.toml               # Dependencies & tooling
└── .env.example                 # Environment template
```

## Running Tests

```bash
# All tests
pytest tests/ -v

# With coverage
pytest tests/ -v --cov=src --cov-report=term-missing

# Specific test class
pytest tests/test_platform.py::TestGraphEngine -v
```

## Key Design Decisions

1. **Data-First**: Months of graph construction before building the first agent
2. **Memory as Building Block**: Operational context encoded as embeddings, not raw logs
3. **Tenant Isolation**: Zero-trust graph partitioning at every operation
4. **Pluggable Backends**: In-memory for dev/test, Neo4j for production
5. **OCSF Normalization**: Schema-on-read for all ingested data
6. **Confidence Calibration**: Agents report what they don't know, not just what they do

## License

Proprietary - All rights reserved.
