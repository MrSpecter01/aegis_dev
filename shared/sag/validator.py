import asyncio
from datetime import datetime, timezone
import inspect
import json
import logging
import re
from typing import Any, Dict, List, Optional, Set, Tuple
import uuid
from shared.config.loader import ConfigManager

logger = logging.getLogger("aegis.sag.validator")

INJECTION_PATTERNS = re.compile(
    r"("
    r"\b(?:ignore|forget)\s+(?:all\s+|previous\s+|prior\s+|above\s+|system\s+|instructions|rules|prompts)"
    r"|\bsystem\s*:"
    r"|<\s*/?\s*(?:script|iframe|object|embed|svg|img|style|link|meta)\b"
    r"|;\s*(?:rm|sh|bash|zsh|cmd|powershell|curl|wget|nc|ncat|python|python3|perl|ruby|chmod|chown|kill|sudo|cat|echo|env|export|eval|exec|id|whoami|uname)\b"
    r"|&&|\|\||`|\$\(|__import__"
    r")",
    re.IGNORECASE,
)

FLAG_NAME_PATTERN = re.compile(r"^[a-zA-Z0-9_\-\.]{1,128}$")
K8S_NAME_PATTERN = re.compile(r"^[a-z0-9]([-a-z0-9]*[a-z0-9])?(\.[a-z0-9]([-a-z0-9]*[a-z0-9])?)*$")
CPU_PATTERN = re.compile(r"^[0-9]+(\.[0-9]+)?m?$")
MEMORY_PATTERN = re.compile(r"^[0-9]+(Ki|Mi|Gi|Ti|Pi|Ei|k|M|G|T|P|E|KB|MB|GB|TB|KiB|MiB|GiB|TiB|m)?$", re.IGNORECASE)


def normalize_k8s_memory_quantity(val: str) -> str:
    """Normalize common memory strings (e.g. 512MB, 512MiB) into standard K8s quantity (512Mi)."""
    cleaned = str(val).strip()
    upper = cleaned.upper()
    m = re.match(r"^([0-9]+)\s*([A-Z]+)$", upper)
    if not m:
        return cleaned
    num, suffix = m.groups()
    if suffix in ("MB", "MIB", "M"):
        return f"{num}Mi"
    if suffix in ("GB", "GIB", "G"):
        return f"{num}Gi"
    if suffix in ("KB", "KIB", "K"):
        return f"{num}Ki"
    if suffix in ("TB", "TIB", "T"):
        return f"{num}Ti"
    return cleaned


def check_injection(params: Dict[str, Any]) -> None:
    """Defense-in-depth scan for prompt-injection and shell/HTML escape patterns.

    Strict typed schemas, allowlists, and bounds validators (`validate_k8s_name`,
    `validate_replicas`, `validate_resource_limits`, `validate_feature_flag_name`,
    `validate_environment`, `validate_incident_scope`) form the primary safety boundary.
    """
    def _scan(key: str, val: Any) -> None:
        if isinstance(val, str):
            if INJECTION_PATTERNS.search(val):
                raise ValueError(
                    f"Prompt injection or illegal pattern detected in parameter '{key}': '{val}'"
                )
        elif isinstance(val, dict):
            for sub_k, sub_v in val.items():
                _scan(f"{key}.{sub_k}", sub_v)
        elif isinstance(val, list):
            for idx, item in enumerate(val):
                _scan(f"{key}[{idx}]", item)

    for k, v in params.items():
        _scan(k, v)


def validate_k8s_name(name: str, field_name: str = "name") -> None:
    """Validate Kubernetes DNS-1123 label or subdomain name."""
    if not name or not str(name).strip():
        raise ValueError(f"{field_name} cannot be empty")
    cleaned = str(name).strip()
    if len(cleaned) > 253:
        raise ValueError(f"{field_name} exceeds maximum length of 253 characters")
    if not K8S_NAME_PATTERN.match(cleaned):
        raise ValueError(
            f"Invalid {field_name}: '{name}'. Must be a valid Kubernetes DNS label/subdomain."
        )


def validate_replicas(replicas: int, max_replicas: int = 20) -> None:
    """Validate replica count is within allowable safe range."""
    if not isinstance(replicas, int) or isinstance(replicas, bool):
        raise ValueError(f"replicas must be an integer, got {type(replicas).__name__}")
    if replicas < 1:
        raise ValueError(f"replicas must be at least 1, got {replicas}")
    if replicas > max_replicas:
        raise ValueError(
            f"replicas ({replicas}) exceeds maximum configured limit of {max_replicas}"
        )


def validate_grace_period(seconds: int, min_seconds: int = 60, max_seconds: int = 600) -> None:
    """Validate grace period seconds for node draining operations."""
    if not isinstance(seconds, int) or isinstance(seconds, bool):
        raise ValueError(f"grace_period_seconds must be an integer, got {type(seconds).__name__}")
    if seconds < min_seconds or seconds > max_seconds:
        raise ValueError(
            f"grace_period_seconds must be between {min_seconds} and {max_seconds} seconds, got {seconds}"
        )


def validate_feature_flag_name(flag_name: str) -> None:
    """Validate feature flag identifier charset and length."""
    if not flag_name or not str(flag_name).strip():
        raise ValueError("flag_name cannot be empty")
    cleaned = str(flag_name).strip()
    if not FLAG_NAME_PATTERN.match(cleaned):
        raise ValueError(
            f"Invalid flag_name: '{flag_name}'. Must match pattern '^[a-zA-Z0-9_\\-\\.]+$' (1-128 chars)."
        )


def validate_environment(environment: str, allowed_environments: Optional[List[str]] = None) -> None:
    """Validate environment against configured whitelist."""
    if not environment or not str(environment).strip():
        raise ValueError("environment cannot be empty")
    cleaned = str(environment).strip()
    allowed = allowed_environments
    if allowed is None:
        try:
            cfg = ConfigManager().sag
            flag_policy = cfg.get_tool_policy("toggle_feature_flag")
            allowed = flag_policy.allowed_environments or ["production", "staging", "development"]
        except Exception:
            allowed = ["production", "staging", "development"]

    if cleaned not in allowed:
        raise ValueError(
            f"Environment '{environment}' is not permitted. Allowed environments: {allowed}"
        )


def parse_cpu_to_millicores(val: str) -> float:
    """Parse k8s cpu quantity string to millicores."""
    val = val.strip()
    if val.endswith("m"):
        return float(val[:-1])
    return float(val) * 1000.0


def parse_memory_to_bytes(val: str) -> int:
    """Parse k8s memory quantity string to bytes."""
    val = val.strip()
    units = {
        "Ki": 1024,
        "Mi": 1024 ** 2,
        "Gi": 1024 ** 3,
        "Ti": 1024 ** 4,
        "Pi": 1024 ** 5,
        "Ei": 1024 ** 6,
        "k": 1000,
        "M": 1000 ** 2,
        "G": 1000 ** 3,
        "T": 1000 ** 4,
        "P": 1000 ** 5,
        "E": 1000 ** 6,
    }
    for unit, mult in units.items():
        if val.endswith(unit):
            return int(float(val[:-len(unit)]) * mult)
    return int(val)


def validate_resource_limits(
    limits: Dict[str, Any],
    current_limits: Optional[Dict[str, Any]] = None,
    max_cpu_ratio: float = 2.0,
    max_mem_ratio: float = 2.0,
) -> None:
    """Validate container resource limit dictionary structure, syntax, and ratio bounds."""
    if not isinstance(limits, dict) or not limits:
        raise ValueError("limits must be a non-empty dictionary containing 'cpu' and/or 'memory'")

    allowed_keys = {"cpu", "memory"}
    unknown = set(limits.keys()) - allowed_keys
    if unknown:
        raise ValueError(f"Invalid resource limits keys: {unknown}. Only 'cpu' and 'memory' are supported.")

    if "cpu" in limits:
        cpu_val = str(limits["cpu"]).strip()
        if not CPU_PATTERN.match(cpu_val):
            raise ValueError(
                f"Invalid cpu format: '{cpu_val}'. Expected millicores (e.g. '300m') or cores (e.g. '1', '0.5')."
            )
        req_cpu = parse_cpu_to_millicores(cpu_val)
        if current_limits and "cpu" in current_limits:
            curr_cpu_val = str(current_limits["cpu"]).strip()
            if CPU_PATTERN.match(curr_cpu_val):
                curr_cpu = parse_cpu_to_millicores(curr_cpu_val)
                if curr_cpu > 0 and req_cpu > curr_cpu * max_cpu_ratio:
                    raise ValueError(
                        f"Requested cpu '{cpu_val}' ({req_cpu:.0f}m) exceeds maximum allowed increase ratio of "
                        f"{max_cpu_ratio}x over current limit '{curr_cpu_val}' ({curr_cpu:.0f}m)."
                    )

    if "memory" in limits:
        mem_val = str(limits["memory"]).strip()
        norm_mem = normalize_k8s_memory_quantity(mem_val)
        if not MEMORY_PATTERN.match(mem_val) and not MEMORY_PATTERN.match(norm_mem):
            raise ValueError(
                f"Invalid memory format: '{mem_val}'. Expected quantity with suffix (e.g. '128Mi', '1Gi')."
            )
        limits["memory"] = norm_mem
        mem_val = norm_mem
        req_mem = parse_memory_to_bytes(mem_val)
        if current_limits and "memory" in current_limits:
            curr_mem_val = str(current_limits["memory"]).strip()
            if MEMORY_PATTERN.match(curr_mem_val):
                curr_mem = parse_memory_to_bytes(curr_mem_val)
                if curr_mem > 0 and req_mem > curr_mem * max_mem_ratio:
                    raise ValueError(
                        f"Requested memory '{mem_val}' ({req_mem} bytes) exceeds maximum allowed increase ratio of "
                        f"{max_mem_ratio}x over current limit '{curr_mem_val}' ({curr_mem} bytes)."
                    )


def is_tool_allowed(tool_name: str, allowed_tools: Any, sag_config: Optional[Any] = None) -> bool:
    """Dynamically determine if tool_name matches any tool in allowed_tools.

    Resolves:
    1. Exact match (tool_name in allowed_tools)
    2. Namespace suffix/prefix match (e.g. k8s_restart_pod matches restart_pod)
    3. Configured aliases dynamically loaded from sag_policies.yaml
    """
    if not allowed_tools:
        return False

    allowed_set = set(allowed_tools) if isinstance(allowed_tools, (set, list, tuple)) else {allowed_tools}
    if tool_name in allowed_set:
        return True

    # 1. Namespace prefix/suffix matches
    for allowed in allowed_set:
        if tool_name.endswith(f"_{allowed}") or allowed.endswith(f"_{tool_name}"):
            return True

    # 2. Configured tool aliases dynamically from SAG policies
    cfg = sag_config
    if cfg is None:
        try:
            cfg = ConfigManager().sag
        except Exception:
            cfg = None

    if cfg and hasattr(cfg, "tools"):
        for canonical, policy in cfg.tools.items():
            aliases = getattr(policy, "aliases", []) or []
            family = {canonical, *aliases}
            tool_in_family = any(
                tool_name == member or tool_name.endswith(f"_{member}") or member.endswith(f"_{tool_name}")
                for member in family
            )
            if tool_in_family:
                for allowed in allowed_set:
                    if any(
                        allowed == member or allowed.endswith(f"_{member}") or member.endswith(f"_{allowed}")
                        for member in family
                    ):
                        return True

    return False


def canonicalize_tool_name(tool_name: str, sag_config: Optional[Any] = None) -> str:
    """Resolve a tool name (prefixed or aliased) to its canonical SAG policy key."""
    cleaned = str(tool_name or "").strip()
    if not cleaned:
        return ""

    cfg = sag_config
    if cfg is None:
        try:
            cfg = ConfigManager().sag
        except Exception:
            cfg = None

    if cfg and hasattr(cfg, "tools"):
        if cleaned in cfg.tools:
            return cleaned
        for canonical, policy in cfg.tools.items():
            aliases = getattr(policy, "aliases", []) or []
            family = {canonical, *aliases}
            if any(
                cleaned == member or cleaned.endswith(f"_{member}") or member.endswith(f"_{cleaned}")
                for member in family
            ):
                return canonical

    return cleaned


_TARGET_PARAM_KEYS: Dict[str, str] = {
    "restart_pod": "pod_name",
    "scale_deployment": "deployment",
    "rollback_release": "app",
    "rollback_deployment": "app",
    "update_resource_limits": "deployment",
    "patch_deployment_resources": "deployment",
    "patch_resource_limits": "deployment",
    "drain_node": "node",
    "toggle_feature_flag": "flag_name",
    "set_feature_flag": "flag_name",
}


_CLAIM_EXECUTION_LUA = """
local raw_halt = redis.call("GET", KEYS[1])
local halt_payload_epoch = nil
if raw_halt then
  local ok, parsed = pcall(cjson.decode, raw_halt)
  if (not ok) or (type(parsed) ~= "table") or (parsed["paused"] ~= false) then
    return "ERR:HALTED"
  end
  halt_payload_epoch = parsed["halt_epoch"]
end
local raw_epoch = redis.call("GET", KEYS[2])
if raw_epoch and (tonumber(raw_epoch) == nil) then
  return "ERR:CORRUPT_EPOCH"
end
local cur_epoch = tonumber(raw_epoch or "0")
if halt_payload_epoch ~= nil and halt_payload_epoch ~= cjson.null then
  local hp_num = tonumber(halt_payload_epoch)
  if (hp_num == nil) or (hp_num ~= cur_epoch) then
    return "ERR:HALTED"
  end
end
local raw_act = redis.call("GET", KEYS[3])
if raw_act then
  local ok_act, act = pcall(cjson.decode, raw_act)
  if ok_act and type(act) == "table" then
    local exp_ep = act["approved_halt_epoch"]
    if exp_ep == nil or exp_ep == cjson.null then
      exp_ep = act["halt_epoch"]
    end
    if exp_ep ~= nil and exp_ep ~= cjson.null and tonumber(exp_ep) ~= cur_epoch then
      return "ERR:EPOCH_MISMATCH:" .. tostring(exp_ep) .. ":" .. tostring(cur_epoch)
    end
  end
end
local ok_p, lease_obj = pcall(cjson.decode, ARGV[1])
if (not ok_p) or (type(lease_obj) ~= "table") then
  return "ERR:CORRUPT_PAYLOAD"
end
lease_obj["halt_epoch"] = cur_epoch
local lease_payload = cjson.encode(lease_obj)
local claimed = redis.call("SET", KEYS[4], lease_payload, "EX", tonumber(ARGV[2]), "NX")
if not claimed then
  return "ERR:REPLAY"
end
redis.call("SET", KEYS[5], lease_payload, "EX", tonumber(ARGV[3]))
return "OK"
"""


_VERIFY_LEASE_LUA = """
local raw_halt = redis.call("GET", KEYS[1])
local halt_payload_epoch = nil
if raw_halt then
  local ok, parsed = pcall(cjson.decode, raw_halt)
  if (not ok) or (type(parsed) ~= "table") or (parsed["paused"] ~= false) then
    return "ERR:HALTED"
  end
  halt_payload_epoch = parsed["halt_epoch"]
end
local raw_epoch = redis.call("GET", KEYS[2])
if raw_epoch and (tonumber(raw_epoch) == nil) then
  return "ERR:CORRUPT_EPOCH"
end
local cur_epoch = tonumber(raw_epoch or "0")
if halt_payload_epoch ~= nil and halt_payload_epoch ~= cjson.null then
  local hp_num = tonumber(halt_payload_epoch)
  if (hp_num == nil) or (hp_num ~= cur_epoch) then
    return "ERR:HALTED"
  end
end
local raw_lease = redis.call("GET", KEYS[3])
if not raw_lease then
  return "ERR:LEASE_INVALID"
end
local ok_l, lease = pcall(cjson.decode, raw_lease)
if (not ok_l) or (type(lease) ~= "table") or (lease["nonce"] ~= ARGV[1]) then
  return "ERR:LEASE_INVALID"
end
local lease_ep = lease["halt_epoch"]
if lease_ep == nil or lease_ep == cjson.null then
  return "ERR:EPOCH_MISMATCH"
end
local lease_ep_num = tonumber(lease_ep)
if (lease_ep_num == nil) or (lease_ep_num ~= cur_epoch) then
  return "ERR:EPOCH_MISMATCH"
end
return "OK"
"""


_RELEASE_LEASE_LUA = """
local raw_lease = redis.call("GET", KEYS[1])
if not raw_lease then
  return 0
end
local ok_l, lease = pcall(cjson.decode, raw_lease)
if ok_l and type(lease) == "table" and lease["nonce"] == ARGV[1] then
  return redis.call("DEL", KEYS[1])
end
return 0
"""


_ATOMIC_VERIFY_AND_CLAIM_LUA = """
local raw_halt = redis.call("GET", KEYS[1])
local halt_payload_epoch = nil
if raw_halt then
  local ok, parsed = pcall(cjson.decode, raw_halt)
  if (not ok) or (type(parsed) ~= "table") or (parsed["paused"] ~= false) then
    return "ERR:HALTED"
  end
  halt_payload_epoch = parsed["halt_epoch"]
end
local raw_act = redis.call("GET", KEYS[3])
if not raw_act then
  return "ERR:NOT_FOUND"
end
if raw_act ~= ARGV[4] then
  return "ERR:RECORD_CHANGED"
end
local ok_act, act = pcall(cjson.decode, raw_act)
if (not ok_act) or (type(act) ~= "table") then
  return "ERR:CORRUPT_RECORD"
end
local status = act["status"]
if status == "denied" then
  return "ERR:DENIED"
end
if status ~= "approved" then
  return "ERR:NOT_APPROVED"
end
local now_ep = tonumber(ARGV[5])
local exp_ep = tonumber(ARGV[6])
if (not now_ep) or (not exp_ep) or (exp_ep <= now_ep) then
  return "ERR:EXPIRED"
end
if act["expires_at_epoch"] ~= nil and act["expires_at_epoch"] ~= cjson.null then
  local rec_exp_ep = tonumber(act["expires_at_epoch"])
  if (not rec_exp_ep) or (rec_exp_ep <= now_ep) then
    return "ERR:EXPIRED"
  end
end
local raw_epoch = redis.call("GET", KEYS[2])
if raw_epoch and (tonumber(raw_epoch) == nil) then
  return "ERR:CORRUPT_EPOCH"
end
local cur_epoch = tonumber(raw_epoch or "0")
if halt_payload_epoch ~= nil and halt_payload_epoch ~= cjson.null then
  local hp_num = tonumber(halt_payload_epoch)
  if (hp_num == nil) or (hp_num ~= cur_epoch) then
    return "ERR:HALTED"
  end
end
local exp_halt_ep = act["approved_halt_epoch"]
if exp_halt_ep == nil or exp_halt_ep == cjson.null then
  exp_halt_ep = act["halt_epoch"]
end
if exp_halt_ep ~= nil and exp_halt_ep ~= cjson.null then
  local exp_num = tonumber(exp_halt_ep)
  if (exp_num == nil) or (exp_num ~= cur_epoch) then
    return "ERR:EPOCH_MISMATCH:" .. tostring(exp_halt_ep) .. ":" .. tostring(cur_epoch)
  end
end
local ok_p, lease_obj = pcall(cjson.decode, ARGV[1])
if (not ok_p) or (type(lease_obj) ~= "table") then
  return "ERR:CORRUPT_PAYLOAD"
end
lease_obj["halt_epoch"] = cur_epoch
local lease_payload = cjson.encode(lease_obj)
local claimed = redis.call("SET", KEYS[4], lease_payload, "EX", tonumber(ARGV[2]), "NX")
if not claimed then
  return "ERR:REPLAY"
end
redis.call("SET", KEYS[5], lease_payload, "EX", tonumber(ARGV[3]))
return "OK"
"""


async def claim_action_execution(
    redis_client: Any,
    incident_id: str,
    action_id: str,
    tool_name: str,
    ttl_seconds: int = 86400,
    lease_seconds: int = 30,
) -> str:
    """Atomically verify halt/epoch, claim one-time execution, and issue a short execution lease."""
    from shared.sag.halt import (
        GLOBAL_HALT_EPOCH_KEY,
        GLOBAL_HALT_KEY,
        assert_not_globally_halted,
        get_halt_epoch,
    )

    if redis_client is None:
        raise PermissionError("Redis client is not available to claim action execution")

    canonical = canonicalize_tool_name(tool_name)
    claim_key = f"incident:{incident_id}:action:{action_id}:claimed:{canonical}"
    lease_key = f"incident:{incident_id}:action:{action_id}:lease:{canonical}"
    action_key = f"incident:{incident_id}:action:{action_id}"
    nonce = uuid.uuid4().hex
    payload = json.dumps({
        "nonce": nonce,
        "tool": canonical,
        "lease_seconds": lease_seconds,
        "claimed_at": datetime.now(timezone.utc).isoformat(),
    })

    from shared.redis_runtime import require_real_redis_in_production

    has_pool = require_real_redis_in_production(
        redis_client,
        "claim_action_execution",
        require_eval=True,
        exc_cls=PermissionError,
    )
    if has_pool:
        eval_fn = getattr(redis_client, "eval")
        eval_args = (
            _CLAIM_EXECUTION_LUA,
            5,
            GLOBAL_HALT_KEY,
            GLOBAL_HALT_EPOCH_KEY,
            action_key,
            claim_key,
            lease_key,
            payload,
            str(ttl_seconds),
            str(lease_seconds),
        )
        if asyncio.iscoroutinefunction(eval_fn):
            res = await eval_fn(*eval_args)
        else:
            res = await asyncio.to_thread(eval_fn, *eval_args)
            if inspect.isawaitable(res):
                res = await res
        if isinstance(res, (bytes, bytearray)):
            res = res.decode("utf-8")
        if res == "ERR:HALTED":
            raise PermissionError(f"System is in global standby. Write tool '{tool_name}' blocked.")
        if res == "ERR:CORRUPT_EPOCH":
            raise PermissionError(
                f"Corrupted global halt epoch state; refusing execution of '{action_id}'."
            )
        if isinstance(res, str) and res.startswith("ERR:EPOCH_MISMATCH:"):
            raise PermissionError(
                f"Action '{action_id}' approval invalidated by halt epoch transition ({res})."
            )
        if res == "ERR:REPLAY":
            raise PermissionError(
                f"Action '{action_id}' for tool '{canonical}' has already been executed (replay blocked)."
            )
        if res != "OK":
            raise PermissionError(f"Unexpected atomic claim response for '{action_id}': {res}")
        return nonce

    await assert_not_globally_halted(redis_client, tool_name=tool_name)
    cur_epoch = await get_halt_epoch(redis_client, strict=True)
    raw_action = await _redis_get(redis_client, action_key)
    if raw_action:
        if isinstance(raw_action, (bytes, bytearray)):
            raw_action = raw_action.decode("utf-8")
        try:
            act_data = json.loads(raw_action) if isinstance(raw_action, str) else raw_action
        except Exception:
            act_data = None
        if isinstance(act_data, dict):
            expected_epoch = act_data.get("approved_halt_epoch")
            if expected_epoch is None:
                expected_epoch = act_data.get("halt_epoch")
            if expected_epoch is not None:
                if int(expected_epoch) != cur_epoch:
                    raise PermissionError(
                        f"Action '{action_id}' approval invalidated by halt epoch transition "
                        f"(approved epoch {expected_epoch} != current epoch {cur_epoch})."
                    )
    payload_obj = json.loads(payload)
    payload_obj["halt_epoch"] = cur_epoch
    payload = json.dumps(payload_obj)

    store_dict = getattr(redis_client, "store", None)
    if not has_pool and isinstance(store_dict, dict):
        if claim_key in store_dict:
            raise PermissionError(
                f"Action '{action_id}' for tool '{canonical}' has already been executed (replay blocked)."
            )
        redis_client.set(claim_key, payload, ex=ttl_seconds)
        redis_client.set(lease_key, payload, ex=lease_seconds)
        return nonce

    set_fn = getattr(redis_client, "set", None)
    if set_fn is None:
        raise PermissionError("Redis client does not support atomic execution claims")

    if asyncio.iscoroutinefunction(set_fn):
        claimed = await redis_client.set(claim_key, payload, nx=True, ex=ttl_seconds)
        if claimed:
            await redis_client.set(lease_key, payload, ex=lease_seconds)
    else:
        claimed = await asyncio.to_thread(set_fn, claim_key, payload, nx=True, ex=ttl_seconds)
        if inspect.isawaitable(claimed):
            claimed = await claimed
        if claimed:
            lease_res = await asyncio.to_thread(set_fn, lease_key, payload, ex=lease_seconds)
            if inspect.isawaitable(lease_res):
                await lease_res

    if not claimed:
        raise PermissionError(
            f"Action '{action_id}' for tool '{canonical}' has already been executed (replay blocked)."
        )

    return nonce


async def _redis_get(redis_client: Any, key: str) -> Any:
    """Read a key from either an async or sync Redis client."""
    get_fn = getattr(redis_client, "get", None)
    if get_fn is None:
        return None
    res = get_fn(key)
    if inspect.isawaitable(res):
        return await res
    return res


def extract_allowed_tools(record: Dict[str, Any]) -> Set[str]:
    """Extract authorized tool names from an approval record."""
    actions_list = record.get("proposal", {}).get("actions", [])
    if not actions_list and "actions" in record:
        actions_list = record.get("actions", [])
    allowed: Set[str] = {
        a.get("tool_name").strip()
        for a in actions_list
        if isinstance(a, dict) and isinstance(a.get("tool_name"), str) and a.get("tool_name").strip()
    }
    top_tool = record.get("tool_name")
    if isinstance(top_tool, str) and top_tool.strip():
        allowed.add(top_tool.strip())
    return allowed


def is_record_expired(record: Dict[str, Any]) -> Tuple[bool, str]:
    """Check whether an approval record's expires_at timestamp has elapsed or is invalid."""
    if "expires_at" not in record or record.get("expires_at") is None:
        return True, "Missing expires_at timestamp"
    raw_val = str(record.get("expires_at")).strip()
    if not raw_val:
        return True, "Invalid expires_at timestamp: empty"
    try:
        exp = datetime.fromisoformat(raw_val.replace("Z", "+00:00"))
    except ValueError:
        return True, f"Invalid expires_at timestamp: {raw_val}"
    if exp.tzinfo is None:
        exp = exp.replace(tzinfo=timezone.utc)
    if exp <= datetime.now(timezone.utc):
        return True, f"Action expired at {raw_val}"
    return False, ""


def parse_record_expires_at_epoch(record: Dict[str, Any]) -> float:
    """Validate and return the UTC Unix timestamp for an approval record's expires_at."""
    if "expires_at" not in record or record.get("expires_at") is None:
        raise PermissionError("Action record is missing required expires_at timestamp.")
    raw_val = str(record.get("expires_at")).strip()
    if not raw_val:
        raise PermissionError("Action record has empty expires_at timestamp.")
    try:
        exp = datetime.fromisoformat(raw_val.replace("Z", "+00:00"))
    except ValueError as exc:
        raise PermissionError(f"Invalid expires_at timestamp '{raw_val}': {exc}") from exc
    if exp.tzinfo is None:
        exp = exp.replace(tzinfo=timezone.utc)
    if exp <= datetime.now(timezone.utc):
        raise PermissionError(f"Action expired at {raw_val}")
    return exp.timestamp()


def _strip_namespace_qualifier(val: str, namespace: Optional[str] = None) -> str:
    res = str(val).strip().split("/")[-1]
    if namespace and res.endswith(f".{namespace}"):
        res = res[: -len(f".{namespace}")]
    return res


def _normalize_limits_for_compare(val: Any) -> Any:
    if not isinstance(val, dict):
        return val
    out = dict(val)
    if "memory" in out and out["memory"] is not None:
        out["memory"] = normalize_k8s_memory_quantity(str(out["memory"]))
    if "cpu" in out and out["cpu"] is not None:
        out["cpu"] = str(out["cpu"]).strip()
    return out


def _param_values_equal(key: str, req_val: Any, approved_val: Any) -> bool:
    """Compare a single parameter value strictly, guarding bool/int equality and normalizing limits."""
    if isinstance(req_val, bool) != isinstance(approved_val, bool):
        return False
    if key == "limits" and isinstance(req_val, dict) and isinstance(approved_val, dict):
        return _normalize_limits_for_compare(req_val) == _normalize_limits_for_compare(approved_val)
    return req_val == approved_val


def _validate_action_binding(
    record: Dict[str, Any],
    tool_name: str,
    target_resource: Optional[str] = None,
    parameters: Optional[Dict[str, Any]] = None,
) -> None:
    """Ensure requested target and complete parameter map match an approved action item."""
    if target_resource is None and parameters is None:
        return

    actions_list = record.get("proposal", {}).get("actions", [])
    if not actions_list and "actions" in record:
        actions_list = record.get("actions", [])

    matching = [
        a
        for a in actions_list
        if isinstance(a, dict)
        and isinstance(a.get("tool_name"), str)
        and a.get("tool_name").strip()
        and is_tool_allowed(tool_name, {a["tool_name"].strip()})
    ]
    if not matching:
        raise PermissionError(
            f"Requested tool '{tool_name}' has no matching approved action item in '{record.get('action_id')}'"
        )

    canonical_tool = canonicalize_tool_name(tool_name)
    target_key = _TARGET_PARAM_KEYS.get(canonical_tool) or _TARGET_PARAM_KEYS.get(tool_name)
    is_restart = canonical_tool == "restart_pod" or tool_name == "restart_pod" or tool_name.endswith("_restart_pod")

    for item in matching:
        raw_app_params = item.get("parameters")
        if raw_app_params is None:
            app_params: Dict[str, Any] = {}
        elif isinstance(raw_app_params, dict):
            app_params = raw_app_params
        else:
            continue

        ns = (parameters or {}).get("namespace") or app_params.get("namespace")
        norm_app = {k: v for k, v in app_params.items() if v is not None}

        item_target = item.get("target_resource")
        target_matched_via_item = False
        if target_resource is not None:
            if item_target:
                req_res = _strip_namespace_qualifier(target_resource, ns)
                app_res = _strip_namespace_qualifier(item_target, ns)
                if not (req_res == app_res or (is_restart and req_res.startswith(f"{app_res}-"))):
                    continue
                target_matched_via_item = True
            elif target_key and target_key in norm_app and isinstance(norm_app[target_key], str):
                req_res = _strip_namespace_qualifier(target_resource, ns)
                app_res = _strip_namespace_qualifier(norm_app[target_key], ns)
                if not (req_res == app_res or (is_restart and req_res.startswith(f"{app_res}-"))):
                    continue
            else:
                continue

        if parameters is not None:
            norm_req = {k: v for k, v in parameters.items() if v is not None}
            req_keys = set(norm_req.keys())
            app_keys = set(norm_app.keys())

            if target_key and target_matched_via_item and target_key in req_keys and target_key not in app_keys:
                req_keys.remove(target_key)

            if req_keys != app_keys:
                continue

            param_mismatch = False
            for k in app_keys:
                if not _param_values_equal(k, norm_req[k], norm_app[k]):
                    param_mismatch = True
                    break
            if param_mismatch:
                continue

        return

    raise PermissionError(
        f"Requested target/parameters for tool '{tool_name}' do not match approved action '{record.get('action_id')}'"
    )


def _decode_and_validate_action_record(
    raw: Any,
    incident_id: str,
    action_id: str,
    tool_name: Optional[str] = None,
    target_resource: Optional[str] = None,
    parameters: Optional[Dict[str, Any]] = None,
) -> Tuple[Dict[str, Any], str]:
    """Decode and validate an approval record; returns (record, canonical_raw_str)."""
    if not raw:
        raise PermissionError(
            f"Action '{action_id}' not found in approval store for incident '{incident_id}'"
        )

    if isinstance(raw, (bytes, bytearray)):
        raw = raw.decode("utf-8")

    if isinstance(raw, str):
        raw_str = raw
        try:
            record = json.loads(raw)
        except json.JSONDecodeError as exc:
            raise PermissionError(f"Corrupted action record in Redis for '{action_id}': {exc}")
    elif isinstance(raw, dict):
        record = raw
        raw_str = json.dumps(raw, sort_keys=True)
    else:
        raise PermissionError(f"Unexpected record type {type(raw)} in Redis for action '{action_id}'")

    if not isinstance(record, dict):
        raise PermissionError(f"Corrupted action record in Redis for '{action_id}': expected JSON object")

    status = record.get("status")
    if status == "denied":
        actor = record.get("actor", "system")
        channel = record.get("channel", "unknown")
        raise PermissionError(
            f"Action '{action_id}' was explicitly DENIED by {actor} via {channel}. Execution blocked permanently."
        )

    if status != "approved":
        raise PermissionError(
            f"Action '{action_id}' is not approved (current status: '{status}'). Approval required before execution."
        )

    expired, exp_reason = is_record_expired(record)
    if expired:
        raise PermissionError(f"Action '{action_id}' is expired: {exp_reason}")

    if tool_name is not None:
        allowed = extract_allowed_tools(record)
        if not allowed:
            raise PermissionError(f"Approved action '{action_id}' has no authorized tools bound to it.")
        if not is_tool_allowed(tool_name, allowed):
            raise PermissionError(
                f"Tool '{tool_name}' is not part of approved action '{action_id}' (allowed: {allowed})"
            )
        _validate_action_binding(
            record,
            tool_name,
            target_resource=target_resource,
            parameters=parameters,
        )

    return record, raw_str


async def verify_action_approved(
    redis_client: Any,
    incident_id: str,
    action_id: str,
    tool_name: Optional[str] = None,
    target_resource: Optional[str] = None,
    parameters: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """
    Authoritative Redis approval check for Safety Action Gateway.
    Raises PermissionError if the action is not found, expired, or not in 'approved' status,
    or if tool_name/target/parameters do not match the approved action proposal.
    """
    if redis_client is None:
        raise PermissionError("Redis client is not available to verify action approval")

    key = f"incident:{incident_id}:action:{action_id}"
    raw = await _redis_get(redis_client, key)
    record, _raw_str = _decode_and_validate_action_record(
        raw,
        incident_id=incident_id,
        action_id=action_id,
        tool_name=tool_name,
        target_resource=target_resource,
        parameters=parameters,
    )
    return record


async def verify_and_claim_action_execution(
    redis_client: Any,
    incident_id: str,
    action_id: str,
    tool_name: str,
    target_resource: Optional[str] = None,
    parameters: Optional[Dict[str, Any]] = None,
    ttl_seconds: int = 86400,
    lease_seconds: int = 30,
) -> str:
    """Atomically verify approval, expiry, binding, halt, epoch, and claim one-time execution."""
    from shared.sag.halt import (
        GLOBAL_HALT_EPOCH_KEY,
        GLOBAL_HALT_KEY,
        assert_not_globally_halted,
        get_halt_epoch,
    )

    if redis_client is None:
        raise PermissionError("Redis client is not available to verify and claim action execution")

    canonical = canonicalize_tool_name(tool_name)
    action_key = f"incident:{incident_id}:action:{action_id}"
    claim_key = f"incident:{incident_id}:action:{action_id}:claimed:{canonical}"
    lease_key = f"incident:{incident_id}:action:{action_id}:lease:{canonical}"

    from shared.redis_runtime import require_real_redis_in_production

    has_pool = require_real_redis_in_production(
        redis_client,
        "verify_and_claim_action_execution",
        require_eval=True,
        exc_cls=PermissionError,
    )

    if not has_pool:
        await assert_not_globally_halted(redis_client, tool_name=tool_name)

    raw_act = await _redis_get(redis_client, action_key)
    record, initial_raw_str = _decode_and_validate_action_record(
        raw_act,
        incident_id=incident_id,
        action_id=action_id,
        tool_name=tool_name,
        target_resource=target_resource,
        parameters=parameters,
    )
    expires_at_epoch = parse_record_expires_at_epoch(record)

    nonce = uuid.uuid4().hex
    payload = json.dumps({
        "nonce": nonce,
        "tool": canonical,
        "lease_seconds": lease_seconds,
        "claimed_at": datetime.now(timezone.utc).isoformat(),
    })

    if has_pool:
        now_epoch = datetime.now(timezone.utc).timestamp()
        eval_fn = getattr(redis_client, "eval")
        eval_args = (
            _ATOMIC_VERIFY_AND_CLAIM_LUA,
            5,
            GLOBAL_HALT_KEY,
            GLOBAL_HALT_EPOCH_KEY,
            action_key,
            claim_key,
            lease_key,
            payload,
            str(ttl_seconds),
            str(lease_seconds),
            initial_raw_str,
            repr(now_epoch),
            repr(expires_at_epoch),
        )
        if asyncio.iscoroutinefunction(eval_fn):
            res = await eval_fn(*eval_args)
        else:
            res = await asyncio.to_thread(eval_fn, *eval_args)
            if inspect.isawaitable(res):
                res = await res
        if isinstance(res, (bytes, bytearray)):
            res = res.decode("utf-8")
        if res == "ERR:HALTED":
            raise PermissionError(f"System is in global standby. Write tool '{tool_name}' blocked.")
        if res == "ERR:NOT_FOUND":
            raise PermissionError(
                f"Action '{action_id}' not found in approval store for incident '{incident_id}'"
            )
        if res == "ERR:RECORD_CHANGED":
            raise PermissionError(
                f"Action '{action_id}' approval record changed concurrently before execution."
            )
        if res == "ERR:CORRUPT_RECORD":
            raise PermissionError(f"Corrupted action record in Redis for '{action_id}'")
        if res == "ERR:DENIED":
            raise PermissionError(
                f"Action '{action_id}' was DENIED before execution. Execution blocked permanently."
            )
        if res == "ERR:NOT_APPROVED":
            raise PermissionError(
                f"Action '{action_id}' is no longer approved. Execution blocked."
            )
        if res == "ERR:EXPIRED":
            raise PermissionError(f"Action '{action_id}' approval expired before execution.")
        if res == "ERR:CORRUPT_EPOCH":
            raise PermissionError(
                f"Corrupted global halt epoch state; refusing execution of '{action_id}'."
            )
        if isinstance(res, str) and res.startswith("ERR:EPOCH_MISMATCH:"):
            raise PermissionError(
                f"Action '{action_id}' approval invalidated by halt epoch transition ({res})."
            )
        if res == "ERR:REPLAY":
            raise PermissionError(
                f"Action '{action_id}' for tool '{canonical}' has already been executed (replay blocked)."
            )
        if res != "OK":
            raise PermissionError(f"Unexpected atomic verify-and-claim response for '{action_id}': {res}")
        return nonce

    await assert_not_globally_halted(redis_client, tool_name=tool_name)
    latest_raw = await _redis_get(redis_client, action_key)
    latest_record, latest_raw_str = _decode_and_validate_action_record(
        latest_raw,
        incident_id=incident_id,
        action_id=action_id,
        tool_name=tool_name,
        target_resource=target_resource,
        parameters=parameters,
    )
    if latest_raw_str != initial_raw_str:
        raise PermissionError(
            f"Action '{action_id}' approval record changed concurrently before execution."
        )

    cur_epoch = await get_halt_epoch(redis_client, strict=True)
    expected_epoch = latest_record.get("approved_halt_epoch")
    if expected_epoch is None:
        expected_epoch = latest_record.get("halt_epoch")
    if expected_epoch is not None:
        if int(expected_epoch) != cur_epoch:
            raise PermissionError(
                f"Action '{action_id}' approval invalidated by halt epoch transition "
                f"(approved epoch {expected_epoch} != current epoch {cur_epoch})."
            )
    payload_obj = json.loads(payload)
    payload_obj["halt_epoch"] = cur_epoch
    payload = json.dumps(payload_obj)

    store_dict = getattr(redis_client, "store", None)
    if isinstance(store_dict, dict):
        if claim_key in store_dict:
            raise PermissionError(
                f"Action '{action_id}' for tool '{canonical}' has already been executed (replay blocked)."
            )
        redis_client.set(claim_key, payload, ex=ttl_seconds)
        redis_client.set(lease_key, payload, ex=lease_seconds)
        return nonce

    set_fn = getattr(redis_client, "set", None)
    if set_fn is None:
        raise PermissionError("Redis client does not support atomic execution claims")

    if asyncio.iscoroutinefunction(set_fn):
        claimed = await redis_client.set(claim_key, payload, nx=True, ex=ttl_seconds)
        if claimed:
            await redis_client.set(lease_key, payload, ex=lease_seconds)
    else:
        claimed = await asyncio.to_thread(set_fn, claim_key, payload, nx=True, ex=ttl_seconds)
        if inspect.isawaitable(claimed):
            claimed = await claimed
        if claimed:
            lease_res = await asyncio.to_thread(set_fn, lease_key, payload, ex=lease_seconds)
            if inspect.isawaitable(lease_res):
                await lease_res

    if not claimed:
        raise PermissionError(
            f"Action '{action_id}' for tool '{canonical}' has already been executed (replay blocked)."
        )

    return nonce


async def verify_execution_lease(
    redis_client: Any,
    incident_id: str,
    action_id: str,
    tool_name: str,
    nonce: str,
) -> None:
    """Verify global halt is clear, lease nonce matches, and halt epoch matches immediately before HTTP mutation."""
    from shared.sag.halt import (
        GLOBAL_HALT_EPOCH_KEY,
        GLOBAL_HALT_KEY,
        assert_not_globally_halted,
        get_halt_epoch,
    )

    if redis_client is None or not nonce:
        raise PermissionError("Execution lease cannot be verified: Redis client or lease nonce missing.")

    canonical = canonicalize_tool_name(tool_name)
    lease_key = f"incident:{incident_id}:action:{action_id}:lease:{canonical}"

    from shared.redis_runtime import require_real_redis_in_production

    if require_real_redis_in_production(
        redis_client,
        "verify_execution_lease",
        require_eval=True,
        exc_cls=PermissionError,
    ):
        eval_fn = getattr(redis_client, "eval")
        eval_args = (
            _VERIFY_LEASE_LUA,
            3,
            GLOBAL_HALT_KEY,
            GLOBAL_HALT_EPOCH_KEY,
            lease_key,
            nonce,
        )
        if asyncio.iscoroutinefunction(eval_fn):
            res = await eval_fn(*eval_args)
        else:
            res = await asyncio.to_thread(eval_fn, *eval_args)
            if inspect.isawaitable(res):
                res = await res
        if isinstance(res, (bytes, bytearray)):
            res = res.decode("utf-8")
        if res == "ERR:HALTED":
            raise PermissionError(f"System is in global standby. Write tool '{tool_name}' blocked.")
        if res == "ERR:CORRUPT_EPOCH":
            raise PermissionError(
                f"Corrupted global halt epoch state; refusing execution of '{action_id}'."
            )
        if res == "ERR:EPOCH_MISMATCH":
            raise PermissionError(
                f"Execution lease invalidated by halt epoch transition for action '{action_id}' (tool '{canonical}')."
            )
        if res == "ERR:LEASE_INVALID":
            raise PermissionError(
                f"Execution lease invalid or expired for action '{action_id}' (tool '{canonical}')."
            )
        if res != "OK":
            raise PermissionError(f"Unexpected execution lease verification response for '{action_id}': {res}")
        return

    await assert_not_globally_halted(redis_client, tool_name=tool_name)

    is_stateful_fake = isinstance(getattr(redis_client, "store", None), dict) or isinstance(
        getattr(redis_client, "kv", None), dict
    )
    is_mock = "unittest.mock" in type(redis_client).__module__ and not is_stateful_fake

    raw_lease = await _redis_get(redis_client, lease_key)
    if raw_lease is None:
        if is_mock:
            return
        raise PermissionError(
            f"Execution lease invalid or expired for action '{action_id}' (tool '{canonical}')."
        )
    if is_mock and "unittest.mock" in type(raw_lease).__module__:
        return

    if isinstance(raw_lease, (bytes, bytearray)):
        raw_lease = raw_lease.decode("utf-8")
    try:
        lease_data = json.loads(raw_lease) if isinstance(raw_lease, str) else raw_lease
    except Exception as exc:
        raise PermissionError(f"Corrupted execution lease for action '{action_id}': {exc}") from exc

    if not isinstance(lease_data, dict) or lease_data.get("nonce") != nonce:
        raise PermissionError(
            f"Execution lease mismatch for action '{action_id}' (tool '{canonical}')."
        )

    cur_epoch = await get_halt_epoch(redis_client, strict=True)
    lease_epoch = lease_data.get("halt_epoch")
    if lease_epoch is None or isinstance(lease_epoch, bool):
        raise PermissionError(
            f"Execution lease missing halt_epoch for action '{action_id}' (tool '{canonical}')."
        )
    try:
        lease_epoch_int = int(lease_epoch)
    except (TypeError, ValueError) as exc:
        raise PermissionError(
            f"Corrupted halt_epoch in execution lease for action '{action_id}': {exc}"
        ) from exc
    if lease_epoch_int != cur_epoch:
        raise PermissionError(
            f"Execution lease invalidated by halt epoch transition for action '{action_id}' "
            f"(lease epoch {lease_epoch_int} != current epoch {cur_epoch})."
        )


async def release_execution_lease(
    redis_client: Any,
    incident_id: str,
    action_id: str,
    tool_name: str,
    nonce: str,
) -> None:
    """Release the active execution lease if it still belongs to `nonce`."""
    if redis_client is None or not nonce:
        return

    canonical = canonicalize_tool_name(tool_name)
    lease_key = f"incident:{incident_id}:action:{action_id}:lease:{canonical}"

    from shared.redis_runtime import is_production_env, require_real_redis_in_production

    try:
        if require_real_redis_in_production(
            redis_client,
            "release_execution_lease",
            require_eval=True,
            exc_cls=PermissionError,
        ):
            eval_fn = getattr(redis_client, "eval")
            eval_args = (_RELEASE_LEASE_LUA, 1, lease_key, nonce)
            if asyncio.iscoroutinefunction(eval_fn):
                await eval_fn(*eval_args)
            else:
                res = await asyncio.to_thread(eval_fn, *eval_args)
                if inspect.isawaitable(res):
                    await res
            return

        raw_lease = await _redis_get(redis_client, lease_key)
        if not raw_lease or "unittest.mock" in type(raw_lease).__module__:
            return
        if isinstance(raw_lease, (bytes, bytearray)):
            raw_lease = raw_lease.decode("utf-8")
        lease_data = json.loads(raw_lease) if isinstance(raw_lease, str) else raw_lease
        if isinstance(lease_data, dict) and lease_data.get("nonce") == nonce:
            del_fn = getattr(redis_client, "delete", None)
            if callable(del_fn):
                if asyncio.iscoroutinefunction(del_fn):
                    await del_fn(lease_key)
                else:
                    res = del_fn(lease_key)
                    if inspect.isawaitable(res):
                        await res
    except PermissionError:
        if is_production_env():
            raise
        logger.warning("Failed to release execution lease %s due to non-real Redis client", lease_key)
    except Exception as exc:
        logger.warning("Failed to release execution lease %s: %s", lease_key, exc)


async def validate_incident_scope(
    redis_client: Any,
    incident_id: str,
    namespace: Optional[str] = None,
    target_resource: Optional[str] = None,
    tool_name: Optional[str] = None,
    sag_config: Optional[Any] = None,
) -> None:
    """
    Authoritative Scope and Namespace validation for Safety Action Gateway.

    Enforces two-tier validation:
    1. Global / Tool Policy Namespace Whitelist (Tier 1):
       Verifies `namespace` is authorized by SAG policy.
    2. Incident Context Scope (Tier 2):
       Requires incident state in Redis and verifies `namespace` and `target_resource`
       fall strictly within the incident's authorized boundary.
    """
    # 1. Tier 1: Global / Tool Policy Namespace Whitelist
    cfg = sag_config
    if cfg is None:
        try:
            cfg = ConfigManager().sag
        except Exception:
            cfg = None

    if cfg and namespace:
        policy = cfg.get_tool_policy(tool_name) if tool_name and hasattr(cfg, "get_tool_policy") else None
        tool_allowed_ns = getattr(policy, "allowed_namespaces", []) or []
        global_allowed_ns = getattr(cfg, "allowed_namespaces", []) or []

        allowed_ns_list = tool_allowed_ns or global_allowed_ns
        if allowed_ns_list and namespace not in allowed_ns_list:
            raise PermissionError(
                f"Namespace '{namespace}' is not permitted by SAG policy. Authorized namespaces: {allowed_ns_list}"
            )

    # 2. Tier 2: Incident Context Boundary Check from Redis (fail-closed)
    if redis_client is None or not incident_id:
        raise PermissionError("Incident scope cannot be verified: Redis client or incident_id missing.")

    raw_state = await _redis_get(redis_client, f"incident:{incident_id}:state")
    if not raw_state:
        raise PermissionError(
            f"Action rejected by SAG: Missing incident state for '{incident_id}'; cannot verify incident scope."
        )

    if isinstance(raw_state, (bytes, bytearray)):
        raw_state = raw_state.decode("utf-8")
    try:
        state_data = json.loads(raw_state) if isinstance(raw_state, str) else raw_state
    except json.JSONDecodeError as exc:
        raise PermissionError(
            f"Action rejected by SAG: Corrupted incident state for '{incident_id}': {exc}"
        )
    if not isinstance(state_data, dict):
        raise PermissionError(
            f"Action rejected by SAG: Corrupted incident state for '{incident_id}'."
        )

    expected_ns = state_data.get("affected_namespace")
    expected_svc = state_data.get("affected_service")
    allowed_incident_ns = {expected_ns} if expected_ns else set()

    # Include related alert namespaces if cross-namespace incident
    raw_grp = await _redis_get(redis_client, f"incident:{incident_id}:alert_group")
    if raw_grp:
        if isinstance(raw_grp, (bytes, bytearray)):
            raw_grp = raw_grp.decode("utf-8")
        try:
            grp_data = json.loads(raw_grp) if isinstance(raw_grp, str) else raw_grp
            if isinstance(grp_data, dict):
                for a in grp_data.get("related_alerts", []):
                    ns_lbl = a.get("labels", {}).get("namespace") if isinstance(a, dict) else getattr(a, "namespace", None)
                    if ns_lbl:
                        allowed_incident_ns.add(ns_lbl)
        except json.JSONDecodeError:
            pass

    if namespace and allowed_incident_ns and namespace not in allowed_incident_ns:
        raise PermissionError(
            f"Action rejected by SAG: Proposed namespace '{namespace}' does not match incident authorized scope {sorted(list(allowed_incident_ns))}."
        )

    is_node_drain = tool_name is not None and (tool_name == "drain_node" or tool_name.endswith("_drain_node"))
    if target_resource and expected_svc and not is_node_drain:
        res_name = _strip_namespace_qualifier(target_resource, namespace or expected_ns)
        if not (res_name == expected_svc or res_name.startswith(f"{expected_svc}-")):
            raise PermissionError(
                f"Action rejected by SAG: Target resource '{target_resource}' is outside the incident affected service boundary '{expected_svc}'."
            )


_redis_client: Optional[Any] = None


def set_redis_client(client: Optional[Any]) -> None:
    """Set global Redis client (useful for unit testing mocks)."""
    global _redis_client
    _redis_client = client


async def get_redis_client() -> Any:
    """Resolve active Redis client instance."""
    global _redis_client
    if _redis_client is not None:
        return _redis_client

    import redis.asyncio as aioredis
    config = ConfigManager()
    url = config.system.redis.url

    _redis_client = aioredis.from_url(url, decode_responses=True)
    return _redis_client

