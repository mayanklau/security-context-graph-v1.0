"""Platform configuration with environment-based settings."""

from __future__ import annotations

from enum import Enum
from typing import Optional

from pydantic import Field, SecretStr
from pydantic_settings import BaseSettings, SettingsConfigDict


class Environment(str, Enum):
    DEVELOPMENT = "development"
    STAGING = "staging"
    PRODUCTION = "production"


class GraphDBConfig(BaseSettings):
    """Neo4j / Graph database configuration."""

    model_config = SettingsConfigDict(env_prefix="GRAPH_DB_")

    uri: str = "bolt://localhost:7687"
    username: str = "neo4j"
    password: SecretStr = SecretStr("changeme")
    database: str = "neo4j"
    max_connection_pool_size: int = 100
    connection_timeout: int = 30
    max_transaction_retry_time: int = 30
    encrypted: bool = True


class RedisConfig(BaseSettings):
    """Redis configuration for caching and coordination."""

    model_config = SettingsConfigDict(env_prefix="REDIS_")

    host: str = "localhost"
    port: int = 6379
    password: SecretStr = SecretStr("")
    db: int = 0
    ssl: bool = False
    max_connections: int = 50
    socket_timeout: int = 5


class KafkaConfig(BaseSettings):
    """Apache Kafka configuration for event streaming."""

    model_config = SettingsConfigDict(env_prefix="KAFKA_")

    bootstrap_servers: str = "localhost:9092"
    security_protocol: str = "SASL_SSL"
    sasl_mechanism: str = "PLAIN"
    sasl_username: str = ""
    sasl_password: SecretStr = SecretStr("")
    consumer_group_id: str = "scg-platform"
    auto_offset_reset: str = "earliest"
    max_poll_records: int = 500


class EmbeddingConfig(BaseSettings):
    """Embedding model configuration."""

    model_config = SettingsConfigDict(env_prefix="EMBEDDING_")

    model_name: str = "all-MiniLM-L6-v2"
    dimension: int = 384
    batch_size: int = 64
    cache_enabled: bool = True
    cache_ttl: int = 3600


class SecurityConfig(BaseSettings):
    """Security and authentication configuration."""

    model_config = SettingsConfigDict(env_prefix="SECURITY_")

    jwt_secret_key: SecretStr = SecretStr("CHANGE-ME-IN-PRODUCTION")
    jwt_algorithm: str = "HS256"
    jwt_expiration_minutes: int = 60
    api_key_header: str = "X-API-Key"
    cors_origins: list[str] = ["http://localhost:3000"]
    rate_limit_per_minute: int = 1000
    encryption_key: SecretStr = SecretStr("")


class ObservabilityConfig(BaseSettings):
    """Metrics, tracing, and logging configuration."""

    model_config = SettingsConfigDict(env_prefix="OBS_")

    log_level: str = "INFO"
    log_format: str = "json"
    metrics_port: int = 9090
    tracing_endpoint: str = "http://localhost:14268/api/traces"
    tracing_sample_rate: float = 0.1
    audit_log_enabled: bool = True


class MemoryConfig(BaseSettings):
    """Memory management configuration."""

    model_config = SettingsConfigDict(env_prefix="MEMORY_")

    similarity_threshold: float = 0.92
    confidence_decay_rate: float = 0.01
    confidence_decay_interval_hours: int = 24
    max_memory_age_days: int = 365
    min_corroboration_for_auto_trust: int = 3
    max_memories_per_query: int = 50
    extraction_batch_size: int = 32


class PlatformConfig(BaseSettings):
    """Top-level platform configuration."""

    model_config = SettingsConfigDict(
        env_prefix="SCG_",
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    environment: Environment = Environment.DEVELOPMENT
    service_name: str = "security-context-graph"
    version: str = "1.0.0"
    host: str = "0.0.0.0"
    port: int = 8000
    workers: int = 4
    debug: bool = False

    # Sub-configs
    graph_db: GraphDBConfig = Field(default_factory=GraphDBConfig)
    redis: RedisConfig = Field(default_factory=RedisConfig)
    kafka: KafkaConfig = Field(default_factory=KafkaConfig)
    embedding: EmbeddingConfig = Field(default_factory=EmbeddingConfig)
    security: SecurityConfig = Field(default_factory=SecurityConfig)
    observability: ObservabilityConfig = Field(default_factory=ObservabilityConfig)
    memory: MemoryConfig = Field(default_factory=MemoryConfig)

    @property
    def is_production(self) -> bool:
        return self.environment == Environment.PRODUCTION


def get_config() -> PlatformConfig:
    """Get platform configuration singleton."""
    return PlatformConfig()
