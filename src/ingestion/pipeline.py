"""Data Ingestion Pipeline.

Handles normalization, transformation, and loading of security data
from external sources (SIEM, EDR, Identity, Collaboration tools) into
the Security Context Graph using the OCSF schema framework.
"""

from __future__ import annotations

import logging
import uuid
from abc import ABC, abstractmethod
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Optional

from pydantic import BaseModel, Field

from src.models import (
    AlertNode,
    AlertSeverity,
    AssetNode,
    EdgeType,
    IdentityNode,
    NodeType,
    ThreatIntelNode,
)
from src.core.graph_engine import SecurityContextGraphEngine

logger = logging.getLogger(__name__)


# ============================================================================
# OCSF Normalization Schema
# ============================================================================


class OCSFCategory(str, Enum):
    """OCSF event categories."""

    SYSTEM_ACTIVITY = "1"
    FINDINGS = "2"
    IDENTITY_ACCESS = "3"
    NETWORK_ACTIVITY = "4"
    DISCOVERY = "5"
    APPLICATION_ACTIVITY = "6"


class OCSFEvent(BaseModel):
    """Normalized security event in OCSF format."""

    event_id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    category: OCSFCategory
    class_uid: int
    severity: int  # 0-6 in OCSF
    time: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    message: str = ""
    raw_data: dict[str, Any] = Field(default_factory=dict)

    # Source context
    source_product: str = ""
    source_vendor: str = ""

    # Actor
    actor_user: Optional[str] = None
    actor_process: Optional[str] = None

    # Target
    target_host: Optional[str] = None
    target_ip: Optional[str] = None
    target_user: Optional[str] = None

    # Enrichment
    mitre_tactics: list[str] = Field(default_factory=list)
    mitre_techniques: list[str] = Field(default_factory=list)
    observables: list[dict[str, Any]] = Field(default_factory=list)

    def to_alert_severity(self) -> AlertSeverity:
        """Map OCSF severity (0-6) to SCG AlertSeverity."""
        if self.severity >= 5:
            return AlertSeverity.CRITICAL
        elif self.severity >= 4:
            return AlertSeverity.HIGH
        elif self.severity >= 3:
            return AlertSeverity.MEDIUM
        elif self.severity >= 2:
            return AlertSeverity.LOW
        return AlertSeverity.INFORMATIONAL


# ============================================================================
# Connector Interface
# ============================================================================


class IngestionConnector(ABC):
    """Base class for all data source connectors."""

    def __init__(self, name: str, integration_type: str) -> None:
        self.name = name
        self.integration_type = integration_type
        self._event_count = 0
        self._error_count = 0

    @abstractmethod
    def normalize(self, raw_event: dict[str, Any]) -> OCSFEvent:
        """Normalize a raw event to OCSF format."""
        ...

    @abstractmethod
    def validate(self, event: dict[str, Any]) -> bool:
        """Validate a raw event before processing."""
        ...

    @property
    def stats(self) -> dict[str, Any]:
        return {
            "connector": self.name,
            "events_processed": self._event_count,
            "errors": self._error_count,
        }


# ============================================================================
# SIEM Connectors
# ============================================================================


class SplunkConnector(IngestionConnector):
    """Splunk SIEM connector for alert ingestion."""

    def __init__(self) -> None:
        super().__init__("splunk", "siem")

    def validate(self, event: dict[str, Any]) -> bool:
        required = {"result", "sid"}
        return required.issubset(event.keys())

    def normalize(self, raw_event: dict[str, Any]) -> OCSFEvent:
        self._event_count += 1
        result = raw_event.get("result", {})
        severity_map = {"critical": 5, "high": 4, "notable": 3, "medium": 3, "low": 2, "info": 1}
        sev_str = str(result.get("urgency", result.get("severity", "medium"))).lower()

        return OCSFEvent(
            category=OCSFCategory.FINDINGS,
            class_uid=2001,
            severity=severity_map.get(sev_str, 3),
            message=result.get("search_name", result.get("_raw", "")),
            raw_data=raw_event,
            source_product="Splunk Enterprise Security",
            source_vendor="Splunk",
            target_host=result.get("dest", result.get("host")),
            target_ip=result.get("dest_ip"),
            target_user=result.get("user"),
            mitre_tactics=result.get("mitre_attack_tactics", "").split(",") if result.get("mitre_attack_tactics") else [],
            mitre_techniques=result.get("mitre_attack_techniques", "").split(",") if result.get("mitre_attack_techniques") else [],
        )


class SentinelConnector(IngestionConnector):
    """Microsoft Sentinel SIEM connector."""

    def __init__(self) -> None:
        super().__init__("sentinel", "siem")

    def validate(self, event: dict[str, Any]) -> bool:
        return "properties" in event or "AlertName" in event

    def normalize(self, raw_event: dict[str, Any]) -> OCSFEvent:
        self._event_count += 1
        props = raw_event.get("properties", raw_event)
        severity_map = {"high": 4, "medium": 3, "low": 2, "informational": 1}

        return OCSFEvent(
            category=OCSFCategory.FINDINGS,
            class_uid=2001,
            severity=severity_map.get(str(props.get("Severity", "medium")).lower(), 3),
            message=props.get("AlertName", props.get("Description", "")),
            raw_data=raw_event,
            source_product="Microsoft Sentinel",
            source_vendor="Microsoft",
            target_host=props.get("CompromisedEntity"),
            target_user=props.get("AccountEntity", {}).get("Name") if isinstance(props.get("AccountEntity"), dict) else None,
            mitre_tactics=[t.strip() for t in str(props.get("Tactics", "")).split(",") if t.strip()],
            mitre_techniques=[t.strip() for t in str(props.get("Techniques", "")).split(",") if t.strip()],
        )


class CrowdStrikeConnector(IngestionConnector):
    """CrowdStrike Falcon EDR connector."""

    def __init__(self) -> None:
        super().__init__("crowdstrike", "edr")

    def validate(self, event: dict[str, Any]) -> bool:
        return "event" in event or "detect_id" in event

    def normalize(self, raw_event: dict[str, Any]) -> OCSFEvent:
        self._event_count += 1
        severity_map = {5: 5, 4: 4, 3: 3, 2: 2, 1: 1}
        raw_sev = raw_event.get("max_severity", raw_event.get("severity", 3))

        return OCSFEvent(
            category=OCSFCategory.FINDINGS,
            class_uid=2001,
            severity=severity_map.get(int(raw_sev), 3),
            message=raw_event.get("detect_description", raw_event.get("tactic", "")),
            raw_data=raw_event,
            source_product="CrowdStrike Falcon",
            source_vendor="CrowdStrike",
            target_host=raw_event.get("hostname", raw_event.get("computer_name")),
            target_ip=raw_event.get("local_ip"),
            target_user=raw_event.get("user_name"),
            actor_process=raw_event.get("filename"),
            mitre_tactics=[raw_event["tactic"]] if raw_event.get("tactic") else [],
            mitre_techniques=[raw_event["technique"]] if raw_event.get("technique") else [],
        )


# ============================================================================
# Ingestion Pipeline
# ============================================================================


class IngestionPipeline:
    """Orchestrates the ingestion of security data into the SCG.

    Flow: Raw Event → Connector (normalize) → Enrichment → Graph Loading
    """

    def __init__(self, graph_engine: SecurityContextGraphEngine) -> None:
        self.graph = graph_engine
        self._connectors: dict[str, IngestionConnector] = {}
        self._dead_letter_queue: list[dict[str, Any]] = []
        self._register_default_connectors()

    def _register_default_connectors(self) -> None:
        self.register_connector(SplunkConnector())
        self.register_connector(SentinelConnector())
        self.register_connector(CrowdStrikeConnector())

    def register_connector(self, connector: IngestionConnector) -> None:
        self._connectors[connector.name] = connector
        logger.info(f"Registered connector: {connector.name}")

    def ingest_event(
        self,
        raw_event: dict[str, Any],
        source: str,
        tenant_id: str,
    ) -> Optional[AlertNode]:
        """Ingest a single raw event from a named source.

        Returns the created AlertNode or None if ingestion failed.
        """
        connector = self._connectors.get(source)
        if not connector:
            logger.error(f"No connector registered for source: {source}")
            self._dead_letter_queue.append({"event": raw_event, "source": source, "error": "no_connector"})
            return None

        try:
            if not connector.validate(raw_event):
                logger.warning(f"Event validation failed for source {source}")
                self._dead_letter_queue.append({"event": raw_event, "source": source, "error": "validation_failed"})
                return None

            ocsf_event = connector.normalize(raw_event)
            return self._load_event_to_graph(ocsf_event, tenant_id)

        except Exception as e:
            logger.error(f"Ingestion error for source {source}: {e}")
            connector._error_count += 1
            self._dead_letter_queue.append({"event": raw_event, "source": source, "error": str(e)})
            return None

    def ingest_batch(
        self,
        events: list[dict[str, Any]],
        source: str,
        tenant_id: str,
    ) -> list[AlertNode]:
        """Ingest a batch of events."""
        results = []
        for event in events:
            alert = self.ingest_event(event, source, tenant_id)
            if alert:
                results.append(alert)
        logger.info(f"Batch ingestion: {len(results)}/{len(events)} events processed from {source}")
        return results

    def _load_event_to_graph(self, event: OCSFEvent, tenant_id: str) -> AlertNode:
        """Load a normalized OCSF event into the Security Context Graph."""
        # Create alert node
        alert = self.graph.create_alert(
            tenant_id=tenant_id,
            alert_source=event.source_product,
            alert_id_external=event.event_id,
            title=event.message[:200],
            description=event.message,
            severity=event.to_alert_severity(),
            raw_payload=event.raw_data,
            mitre_tactics=event.mitre_tactics,
            mitre_techniques=event.mitre_techniques,
            ocsf_category=event.category.value,
        )

        # Create or link asset node if target host is known
        if event.target_host:
            asset = self._resolve_or_create_asset(event, tenant_id)
            if asset:
                self.graph.link_nodes(
                    source_id=asset.id,
                    target_id=alert.id,
                    edge_type=EdgeType.TRIGGERED,
                    tenant_id=tenant_id,
                )

        # Create or link identity node if user is known
        if event.target_user:
            identity = self._resolve_or_create_identity(event, tenant_id)
            if identity:
                self.graph.link_nodes(
                    source_id=identity.id,
                    target_id=alert.id,
                    edge_type=EdgeType.TRIGGERED,
                    tenant_id=tenant_id,
                )

        return alert

    def _resolve_or_create_asset(self, event: OCSFEvent, tenant_id: str) -> Optional[AssetNode]:
        """Find existing asset by hostname or create a new one."""
        existing = self.graph.backend.query_nodes(
            NodeType.ASSET, tenant_id, {"hostname": event.target_host}
        )
        if existing:
            asset = existing[0]
            if isinstance(asset, AssetNode):
                asset.last_seen = datetime.now(timezone.utc)
                return asset

        return self.graph.create_asset(
            tenant_id=tenant_id,
            hostname=event.target_host,
            ip_addresses=[event.target_ip] if event.target_ip else [],
        )

    def _resolve_or_create_identity(self, event: OCSFEvent, tenant_id: str) -> Optional[IdentityNode]:
        """Find existing identity by username or create a new one."""
        existing = self.graph.backend.query_nodes(
            NodeType.IDENTITY, tenant_id, {"username": event.target_user}
        )
        if existing:
            return existing[0] if isinstance(existing[0], IdentityNode) else None

        return self.graph.create_identity(
            tenant_id=tenant_id,
            username=event.target_user,
        )

    def get_dead_letter_queue(self) -> list[dict[str, Any]]:
        return self._dead_letter_queue

    def get_stats(self) -> dict[str, Any]:
        return {
            "connectors": {name: c.stats for name, c in self._connectors.items()},
            "dead_letter_queue_size": len(self._dead_letter_queue),
        }
