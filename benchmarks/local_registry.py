"""In-memory Mongo-compatible records for isolated local HTTP benchmarks."""

from __future__ import annotations

import os
from copy import deepcopy
from typing import Any


class LocalRegistryCollection:
    def __init__(self, documents: list[dict[str, Any]] | None = None) -> None:
        self.documents = documents or []

    def _matches(self, document: dict[str, Any], query: dict[str, Any]) -> bool:
        for key, expected in query.items():
            actual = document.get(key)
            if isinstance(expected, dict) and "$ne" in expected:
                if actual == expected["$ne"]:
                    return False
            elif actual != expected:
                return False
        return True

    def find_one(self, query: dict[str, Any]) -> dict[str, Any] | None:
        return next(
            (deepcopy(document) for document in self.documents if self._matches(document, query)),
            None,
        )

    def find(self, query: dict[str, Any]) -> list[dict[str, Any]]:
        return [
            deepcopy(document)
            for document in self.documents
            if self._matches(document, query)
        ]

    def update_one(
        self,
        query: dict[str, Any],
        update: dict[str, Any],
        upsert: bool = False,
    ) -> None:
        document = next(
            (item for item in self.documents if self._matches(item, query)),
            None,
        )
        if document is None:
            if not upsert:
                return
            document = {
                key: value
                for key, value in query.items()
                if not isinstance(value, dict)
            }
            self.documents.append(document)
        document.update(deepcopy(update.get("$set", {})))

    def insert_one(self, document: dict[str, Any]) -> None:
        self.documents.append(deepcopy(document))


class LocalRegistryDatabase:
    def __init__(self) -> None:
        api_key = os.getenv("MCP_API_KEY", "")
        consumer = os.getenv("MCP_BENCHMARK_CONSUMER", "paper-benchmark")
        project_keys = [
            key.strip()
            for key in os.getenv("MCP_BENCHMARK_PROJECTS", "PROJ,DEMO,TEST").split(",")
            if key.strip()
        ]
        consumers = []
        if api_key:
            consumers.append(
                {
                    "api_key": api_key,
                    "consumer": consumer,
                    "type": "rest-api",
                    "allowed_tools": ["*"],
                    "projects": project_keys,
                    "rate_limit": int(os.getenv("MCP_BENCHMARK_RATE_LIMIT", "1000")),
                    "is_active": True,
                }
            )
        noisy_api_key = os.getenv("MCP_BENCHMARK_NOISY_API_KEY", "")
        if noisy_api_key:
            consumers.append(
                {
                    "api_key": noisy_api_key,
                    "consumer": os.getenv(
                        "MCP_BENCHMARK_NOISY_CONSUMER", "paper-benchmark-noisy"
                    ),
                    "type": "rest-api",
                    "allowed_tools": ["*"],
                    "projects": project_keys,
                    "rate_limit": int(
                        os.getenv("MCP_BENCHMARK_NOISY_RATE_LIMIT", "5")
                    ),
                    "is_active": True,
                }
            )
        self.collections = {
            "mcp_consumers": LocalRegistryCollection(consumers),
            "mcp_tool_registry": LocalRegistryCollection(
                [
                    {"tool_name": name, "is_active": True}
                    for name in (
                        "health_status",
                        "get_jira_issues",
                        "jira_get_issue_details",
                        "teradata_read_query",
                    )
                ]
            ),
        }

    def __getitem__(self, collection_name: str) -> LocalRegistryCollection:
        if collection_name not in self.collections:
            self.collections[collection_name] = LocalRegistryCollection()
        return self.collections[collection_name]


class _Admin:
    def command(self, name: str) -> dict[str, int]:
        if name != "ping":
            raise ValueError(f"Unsupported local registry command: {name}")
        return {"ok": 1}


class LocalRegistryClient:
    """Subset of the MongoClient API used by benchmark setup and gateway code."""

    def __init__(self, *_: Any, **__: Any) -> None:
        self.admin = _Admin()
        self._databases: dict[str, LocalRegistryDatabase] = {}

    def __getitem__(self, database_name: str) -> LocalRegistryDatabase:
        if database_name not in self._databases:
            self._databases[database_name] = LocalRegistryDatabase()
        return self._databases[database_name]

    def close(self) -> None:
        return
