"""
Enterprise MCP Gateway - Two-Layer Sliding-Window Rate Limiter.

Protects both individual consumers and shared backend systems via
two independent enforcement layers:

    Layer 1 (inner): Per-consumer limit from RBAC role (e.g., 15/min)
    Layer 2 (outer): Per-tool-group global limit from config (e.g., 59/min for Jira)

Formal algorithm (LaTeX-aligned sliding window):

    N_window(t) = C_current + C_previous * (1 - (t - t_start) / T)  <=  L

Where:
    N_window(t)  = weighted request count at evaluation time t
    C_current    = requests in current window partition
    C_previous   = requests in preceding window partition
    t_start      = start of current window
    T            = window duration (default 60s)
    L            = rate limit threshold

Implementation uses exact per-request timestamps for precise sliding-window
semantics rather than bucketed approximation.

No bypass: every call passes through both layers. A caller-supplied header
is not evidence of a separate backend quota, so user-provided credentials
    (PAT or backend-specific credentials) do not skip rate limiting.

Design principles:
    - In-memory state is the zero-service default
    - Optional Redis state is atomic across gateway workers and replicas
    - Redis failures fail closed by default when Redis mode is selected
    - Two independent layers both must pass
    - Structured error responses with retry_after_seconds
"""

from __future__ import annotations

import functools
import hashlib
import logging
import threading
import time
import uuid
from collections.abc import Callable
from typing import Any

from gateway.config.settings import (
    RATE_LIMIT_BACKEND,
    RATE_LIMIT_DEFAULT,
    RATE_LIMIT_JIRA,
    RATE_LIMIT_NEO4J,
    RATE_LIMIT_REDIS_FAIL_CLOSED,
    RATE_LIMIT_REDIS_KEY_PREFIX,
    RATE_LIMIT_SNOWFLAKE,
    RATE_LIMIT_TERADATA,
    RATE_LIMIT_WINDOW_SECONDS,
    REDIS_HOST,
    REDIS_PORT,
    REDIS_SSL,
)

logger = logging.getLogger("enterprise-mcp-gateway.ratelimit")

# In-memory sliding window stores
_call_timestamps: dict[str, list[float]] = {}      # group -> [timestamps]
_consumer_timestamps: dict[str, list[float]] = {}   # consumer:group -> [timestamps]
_lock = threading.Lock()
_redis_client: Any | None = None

_REDIS_SLIDING_WINDOW_SCRIPT = """
local now = tonumber(ARGV[1])
local cutoff = now - tonumber(ARGV[2])
local global_limit = tonumber(ARGV[3])
local consumer_limit = tonumber(ARGV[4])
local member = ARGV[5]

local limits = {global_limit, consumer_limit}
for i = 1, 2 do
    local limit = limits[i]
    if limit > 0 then
        local key = KEYS[i]
        redis.call('ZREMRANGEBYSCORE', key, '-inf', cutoff)
        local count = redis.call('ZCARD', key)
        if count >= limit then
            local oldest = redis.call('ZRANGE', key, 0, 0, 'WITHSCORES')
            local wait_ms = tonumber(oldest[2]) + tonumber(ARGV[2]) - now
            return {0, math.max(1, math.ceil(wait_ms / 1000)), i}
        end
    end
end

for i = 1, 2 do
    if limits[i] > 0 then
        redis.call('ZADD', KEYS[i], now, member)
        redis.call('PEXPIRE', KEYS[i], tonumber(ARGV[2]) + 1000)
    end
end
return {1, 0, 0}
"""

# Tool-group limits loaded from environment-backed settings
_GROUP_LIMITS: dict[str, int] = {
    "jira": RATE_LIMIT_JIRA,
    "neo4j": RATE_LIMIT_NEO4J,
    "snowflake": RATE_LIMIT_SNOWFLAKE,
    "teradata": RATE_LIMIT_TERADATA,
}


def _get_rate_limit_for_group(group: str) -> int:
    """Get the rate limit for a tool group.

    Uses the config-loaded environment defaults.

    Args:
        group: Tool group key for the backend family.

    Returns:
        Maximum calls per window for this group.
    """
    return _GROUP_LIMITS.get(group, RATE_LIMIT_DEFAULT)


def _get_group_for_tool(tool_name: str) -> str:
    """Map a tool name to its rate-limit group.

    Args:
        tool_name: The MCP tool name.

    Returns:
        Group key string.
    """
    name = tool_name.lower()
    if name.startswith("jira_") or name.startswith("get_jira"):
        return "jira"
    if name.startswith("neo4j_"):
        return "neo4j"
    if name.startswith("teradata_"):
        return "teradata"
    if name.startswith("snowflake_"):
        return "snowflake"
    return "default"


def _get_consumer_rate_limit() -> int | None:
    """Get the current consumer's rate_limit from the auth middleware context.

    Returns the consumer's rate_limit field, or None if not available.
    """
    try:
        from gateway.middleware.auth import get_current_caller
        caller = get_current_caller()
        if caller and caller.consumer:
            return caller.consumer.rate_limit
    except Exception:
        pass
    return None


def _get_consumer_id() -> str:
    """Get the current consumer's identifier for per-consumer tracking."""
    try:
        from gateway.middleware.auth import get_current_caller
        caller = get_current_caller()
        if caller and caller.consumer:
            return caller.consumer.consumer
    except Exception:
        pass
    return "local"


def _get_redis_client() -> Any:
    """Create the shared Redis client lazily for the optional backend."""
    global _redis_client
    if _redis_client is None:
        try:
            from redis import Redis
        except ImportError as exc:
            raise RuntimeError(
                "Redis rate limiting requires the optional 'redis' package."
            ) from exc
        _redis_client = Redis(
            host=REDIS_HOST,
            port=REDIS_PORT,
            ssl=REDIS_SSL,
            decode_responses=True,
            socket_connect_timeout=1,
            socket_timeout=1,
        )
    return _redis_client


def _check_redis_rate_limit(
    group: str,
    consumer_id: str,
    consumer_limit: int | None,
) -> dict[str, Any] | None:
    """Atomically check and record global and consumer limits in Redis."""
    now_ms = int(time.time() * 1000)
    window_ms = RATE_LIMIT_WINDOW_SECONDS * 1000
    consumer_digest = hashlib.sha256(consumer_id.encode("utf-8")).hexdigest()
    prefix = RATE_LIMIT_REDIS_KEY_PREFIX
    group_tag = "{" + group + "}"
    keys = [
        f"{prefix}:{group_tag}:global",
        f"{prefix}:{group_tag}:consumer:{consumer_digest}",
    ]
    response = _get_redis_client().eval(
        _REDIS_SLIDING_WINDOW_SCRIPT,
        2,
        *keys,
        now_ms,
        window_ms,
        _get_rate_limit_for_group(group),
        consumer_limit or 0,
        f"{now_ms}:{uuid.uuid4().hex}",
    )
    admitted, wait_seconds, layer = (int(value) for value in response)
    if admitted:
        return None

    is_consumer = layer == 2
    limit = consumer_limit if is_consumer else _get_rate_limit_for_group(group)
    limit_type = "consumer" if is_consumer else "global"
    return {
        "error": "rate_limited",
        "group": group,
        "consumer": consumer_id if is_consumer else None,
        "message": f"{limit_type.title()} rate limit reached ({limit} calls per window).",
        "retry_after_seconds": wait_seconds,
        "limit_type": limit_type,
    }


def _redis_unavailable_result(exc: Exception) -> dict[str, Any] | None:
    logger.error("[RATE_LIMIT] Redis backend unavailable: %s", exc)
    if RATE_LIMIT_REDIS_FAIL_CLOSED:
        return {
            "error": "rate_limit_unavailable",
            "message": "Shared rate-limit state is unavailable; request denied.",
            "limit_type": "backend",
        }
    return None


# ======================================================================
# Layer 1: Per-Consumer Rate Limiting
# ======================================================================

def _check_consumer_rate_limit(
    consumer_id: str, group: str, consumer_limit: int
) -> dict[str, Any] | None:
    """Check the per-consumer rate limit (Layer 1 / inner layer).

    Uses exact sliding-window semantics with per-request timestamps:

        timestamps[key] = [ts for ts in timestamps[key] if ts > now - T]
        if len(timestamps[key]) >= L:
            return RATE_LIMITED

    Args:
        consumer_id: The consumer's identifier.
        group: Tool group key.
        consumer_limit: Maximum calls per window for this consumer.

    Returns:
        Error dict with retry_after if exceeded, None if OK.
    """
    now = time.time()
    window = RATE_LIMIT_WINDOW_SECONDS
    key = f"{consumer_id}:{group}"

    if key not in _consumer_timestamps:
        _consumer_timestamps[key] = []

    # Prune timestamps outside the sliding window
    _consumer_timestamps[key] = [
        ts for ts in _consumer_timestamps[key] if ts > now - window
    ]

    if len(_consumer_timestamps[key]) >= consumer_limit:
        wait = int(window - (now - _consumer_timestamps[key][0])) + 1
        return {
            "error": "rate_limited",
            "group": group,
            "consumer": consumer_id,
            "message": (
                f"Consumer rate limit reached ({consumer_limit} calls / {window}s) for "
                f"'{consumer_id}' on '{group}' tools. "
                f"Please wait {wait} seconds before retrying."
            ),
            "retry_after_seconds": wait,
            "limit_type": "consumer",
        }

    return None


# ======================================================================
# Layer 2: Global Per-Tool-Group Rate Limiting
# ======================================================================

def check_rate_limit(group: str) -> dict[str, Any] | None:
    """Check the global per-group rate limit (Layer 2 / outer layer).

    Args:
        group: Tool group key.

    Returns:
        Error dict with retry_after if exceeded, None if OK.
    """
    now = time.time()
    max_calls = _get_rate_limit_for_group(group)
    window = RATE_LIMIT_WINDOW_SECONDS

    if group not in _call_timestamps:
        _call_timestamps[group] = []

    # Prune timestamps outside the sliding window
    _call_timestamps[group] = [
        ts for ts in _call_timestamps[group] if ts > now - window
    ]

    if len(_call_timestamps[group]) >= max_calls:
        wait = int(window - (now - _call_timestamps[group][0])) + 1
        return {
            "error": "rate_limited",
            "group": group,
            "message": (
                f"Global rate limit reached ({max_calls} calls / {window}s) for '{group}' tools. "
                f"Please wait {wait} seconds before retrying."
            ),
            "retry_after_seconds": wait,
            "limit_type": "global",
        }

    return None


# ======================================================================
# Recording
# ======================================================================

def _record_call(group: str, consumer_id: str) -> None:
    """Record a successful call in both global and consumer tracking."""
    now = time.time()
    _call_timestamps.setdefault(group, []).append(now)
    key = f"{consumer_id}:{group}"
    _consumer_timestamps.setdefault(key, []).append(now)


# ======================================================================
# Decorator
# ======================================================================

def rate_limited(fn: Callable) -> Callable:
    """Decorator that enforces two-layer sliding-window rate limiting.

    Layer 1 (inner): Per-consumer limit from the consumer's RBAC profile
    Layer 2 (outer): Per-tool-group limit from gateway configuration

    Both layers must pass for the call to proceed. No credential and no
    request header bypasses rate limiting.

    Usage:
        @rate_limited
        def my_tool_handler(arg1, arg2):
            ...
    """

    @functools.wraps(fn)
    def wrapper(*args: Any, **kwargs: Any) -> Any:
        group = _get_group_for_tool(fn.__name__)
        consumer_id = _get_consumer_id()

        with _lock:
            consumer_limit = _get_consumer_rate_limit()
            if RATE_LIMIT_BACKEND == "redis":
                try:
                    result = _check_redis_rate_limit(group, consumer_id, consumer_limit)
                except Exception as exc:
                    result = _redis_unavailable_result(exc)
                    if result is None:
                        result = _check_memory_rate_limit(group, consumer_id, consumer_limit)
            elif RATE_LIMIT_BACKEND == "memory":
                result = _check_memory_rate_limit(group, consumer_id, consumer_limit)
            else:
                result = {
                    "error": "rate_limit_configuration_error",
                    "message": "RATE_LIMIT_BACKEND must be 'memory' or 'redis'.",
                    "limit_type": "backend",
                }
            if result:
                logger.warning(
                    "[RATE_LIMITED] tool=%s group=%s consumer=%s",
                    fn.__name__, group, consumer_id,
                )
                return result

        start = time.time()
        result = fn(*args, **kwargs)
        duration_ms = (time.time() - start) * 1000

        logger.info(
            "[CALL] tool=%s group=%s consumer=%s duration=%.1fms",
            fn.__name__, group, consumer_id, duration_ms,
        )
        return result

    return wrapper


def _check_memory_rate_limit(
    group: str,
    consumer_id: str,
    consumer_limit: int | None,
) -> dict[str, Any] | None:
    """Apply the existing exact in-memory sliding windows."""
    if consumer_limit is not None:
        consumer_result = _check_consumer_rate_limit(consumer_id, group, consumer_limit)
        if consumer_result:
            return consumer_result
    group_result = check_rate_limit(group)
    if group_result:
        return group_result
    _record_call(group, consumer_id)
    return None
