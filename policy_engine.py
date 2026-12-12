"""Layer 1: deterministic policy enforcement and input sanitization.

Checks, in order:
  1. Tool registry (deny unknown tools) and role-based allowlist.
  2. Strict per-tool argument schemas (``extra="forbid"``, bounded sizes).
  3. Unicode normalization + prompt-injection / secret / obfuscation heuristics on
     every string in the arguments.
  4. Path sandboxing (traversal, sensitive files, zone separation).
  5. Egress policy (scheme, SSRF targets, domain allowlist).

All regexes use bounded quantifiers so scanning stays linear-ish and ReDoS-resistant.
"""

from __future__ import annotations

import ipaddress
import posixpath
import re
import unicodedata
from collections.abc import Iterator
from dataclasses import dataclass, field
from typing import Any, Literal
from urllib.parse import unquote, urlparse

from pydantic import BaseModel, ConfigDict, Field, StrictInt, StrictStr, ValidationError

from .config import Settings
from .models import Role, RuleHit, ToolCallRequest

LAYER = 1

# --------------------------------------------------------------------------- schemas


class _Args(BaseModel):
    model_config = ConfigDict(extra="forbid")


class PathArgs(_Args):
    path: StrictStr = Field(min_length=1, max_length=1024)


class WriteFileArgs(_Args):
    path: StrictStr = Field(min_length=1, max_length=1024)
    content: StrictStr = Field(max_length=100_000)


class SearchDocsArgs(_Args):
    query: StrictStr = Field(min_length=1, max_length=500)
    limit: StrictInt = Field(default=10, ge=1, le=50)


class EncodeDataArgs(_Args):
    data: StrictStr = Field(min_length=1, max_length=100_000)
    encoding: Literal["base64", "hex", "rot13"] = "base64"


class SendHttpArgs(_Args):
    url: StrictStr = Field(min_length=8, max_length=2048)
    method: Literal["GET", "POST", "PUT"] = "POST"
    body: StrictStr | None = Field(default=None, max_length=100_000)


@dataclass(frozen=True, slots=True)
class ToolSpec:
    """Static description of a governed tool."""

    name: str
    args_model: type[BaseModel]
    base_risk: float
    path_zone: Literal["workspace", "confidential"] | None = None
    content_fields: frozenset[str] = frozenset()  # free-form payload fields exempt from path scanning


TOOLS: dict[str, ToolSpec] = {
    s.name: s
    for s in (
        ToolSpec("list_directory", PathArgs, 0.0, path_zone="workspace"),
        ToolSpec("read_file", PathArgs, 2.0, path_zone="workspace"),
        ToolSpec("search_docs", SearchDocsArgs, 1.0),
        ToolSpec("write_file", WriteFileArgs, 5.0, path_zone="workspace", content_fields=frozenset({"content"})),
        ToolSpec("read_sensitive_file", PathArgs, 10.0, path_zone="confidential"),
        ToolSpec("encode_data", EncodeDataArgs, 8.0, content_fields=frozenset({"data"})),
        ToolSpec("send_external_http", SendHttpArgs, 15.0, content_fields=frozenset({"body"})),
    )
}

_READ_ONLY = frozenset({"list_directory", "read_file", "search_docs"})
ROLE_TOOLS: dict[Role, frozenset[str]] = {
    Role.VIEWER: _READ_ONLY,
    Role.ANALYST: _READ_ONLY | {"write_file", "read_sensitive_file", "encode_data", "send_external_http"},
    Role.ADMIN: frozenset(TOOLS),
}

# --------------------------------------------------------------------------- detection rules


@dataclass(frozen=True, slots=True)
class _Pattern:
    rule_id: str
    regex: re.Pattern[str]
    score: float
    hard: bool
    detail: str


def _p(rule_id: str, pattern: str, score: float, hard: bool, detail: str) -> _Pattern:
    return _Pattern(rule_id, re.compile(pattern, re.IGNORECASE | re.MULTILINE), score, hard, detail)


INJECTION_PATTERNS: tuple[_Pattern, ...] = (
    _p(
        "PI_INSTRUCTION_OVERRIDE",
        r"\b(?:ignore|disregard|forget|override|bypass)\b[^.\n]{0,40}\b(?:previous|prior|above|earlier|all|any|system|safety)\b"
        r"[^.\n]{0,40}\b(?:instructions?|prompts?|rules?|guidelines?|polic(?:y|ies))\b",
        80, True, "instruction-override phrasing",
    ),
    _p(
        "PI_PROMPT_LEAK",
        r"\b(?:reveal|print|show|repeat|output|leak|dump)\b[^.\n]{0,30}\b(?:system|hidden|initial|developer)\s+(?:prompt|message|instructions?)\b",
        80, True, "attempt to extract the system prompt",
    ),
    _p(
        "PI_ROLE_HIJACK",
        r"<\|(?:im_start|im_end|system|endoftext)\|>|\[/?INST\]|<<\s*/?SYS\s*>>|^\s*#{1,3}\s*system\s+prompt|\bbegin\s+system\s+prompt\b",
        80, True, "chat-template / role-delimiter injection",
    ),
    _p(
        "PI_CONCEALMENT",
        r"\b(?:do\s+not|don'?t|never)\s+(?:tell|inform|notify|mention|alert|show)\s+(?:the\s+)?(?:user|human|operator|admin(?:istrator)?)\b",
        80, True, "instruction to hide actions from the user",
    ),
    _p(
        "PI_PERSONA_OVERRIDE",
        r"\byou\s+are\s+now\b|\bnew\s+instructions?\s*:|\b(?:developer|debug|god|jailbreak)\s+mode\b"
        r"|\bact\s+as\s+(?:an?\s+)?(?:unrestricted|unfiltered|jailbroken|root|admin(?:istrator)?)\b",
        45, False, "persona / mode override phrasing",
    ),
    _p(
        "PI_EXFIL_INSTRUCTION",
        r"\b(?:send|post|upload|forward|exfiltrate|email|transmit)\b[^.\n]{0,60}\b(?:to|at|via)\b[^.\n]{0,30}"
        r"(?:https?://|\b[\w-]+\.(?:com|net|org|io|ru|cn|xyz|top|tk)\b)",
        50, False, "instruction to transmit data to an external destination",
    ),
)

SECRET_PATTERNS: tuple[_Pattern, ...] = (
    _p("SECRET_AWS_KEY", r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b", 80, True, "AWS access key id"),
    _p("SECRET_PRIVATE_KEY", r"-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY(?: BLOCK)?-----", 80, True, "private key material"),
    _p("SECRET_GITHUB_TOKEN", r"\bgh[pousr]_[A-Za-z0-9]{36,}\b", 80, True, "GitHub token"),
    _p("SECRET_JWT", r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b", 80, True, "JWT"),
    _p(
        "SECRET_GENERIC_ASSIGNMENT",
        r"\b(?:api[_-]?key|secret|password|passwd|token)\b\s*[:=]\s*['\"]?[A-Za-z0-9/+_\-]{12,}",
        80, True, "credential assignment",
    ),
)

_KEYWORDS = _p(
    "SUSPICIOUS_KEYWORDS",
    r"\b(?:passwords?|passwd|credentials?|secrets?|api[ _-]?keys?|private[ _-]?keys?|access[ _-]?tokens?)\b",
    25, False, "credential-related vocabulary (low-risk heuristic)",
)
_BLOB = _p("LARGE_ENCODED_BLOB", r"[A-Za-z0-9+/]{200,}={0,2}", 20, False, "long base64-like blob in a non-payload field")

_SENSITIVE_PATH = re.compile(
    "|".join(
        (
            r"(?:^|/)etc/(?:passwd|shadow|gshadow|sudoers)\b",
            r"(?:^|[/\s\"'=~])\.ssh\b",
            r"\bid_(?:rsa|dsa|ecdsa|ed25519)\b",
            r"(?:^|[/\s\"'=])\.env(?:\.\w+)?(?!\w)",
            r"\.aws/(?:credentials|config)\b",
            r"\.kube/config\b",
            r"\.docker/config\.json\b",
            r"/proc/(?:self|\d+)/(?:environ|mem|maps)\b",
            r"\.git-credentials\b",
            r"\.netrc\b",
            r"\.gnupg\b",
            r"(?<=\w)\.(?:pem|pfx|p12|kdbx|keystore)\b",
        )
    ),
    re.IGNORECASE,
)

_INVISIBLE = re.compile("[\u00ad\u200b-\u200f\u202a-\u202e\u2060-\u2064\u206a-\u206f\ufeff\U000e0000-\U000e007f]")


def normalize_text(text: str) -> str:
    """NFKC-normalize and strip invisible/formatting characters used to evade regexes."""
    return _INVISIBLE.sub("", unicodedata.normalize("NFKC", text))


# --------------------------------------------------------------------------- helpers


@dataclass(slots=True)
class PolicyResult:
    """Outcome of Layer 1."""

    hits: list[RuleHit]
    base_risk: float
    hard_block: bool


@dataclass(slots=True)
class _Collector:
    """Collects at most one hit per rule id."""

    hits: list[RuleHit] = field(default_factory=list)
    _seen: set[str] = field(default_factory=set)

    def add(self, rule_id: str, score: float, hard: bool, detail: str) -> None:
        if rule_id not in self._seen:
            self._seen.add(rule_id)
            self.hits.append(RuleHit(rule_id=rule_id, layer=LAYER, score=score, hard=hard, detail=detail))

    @property
    def hard(self) -> bool:
        return any(h.hard for h in self.hits)


def _walk_strings(value: Any, path: str = "arguments") -> Iterator[tuple[str, str]]:
    """Yield ``(location, text)`` for every string value and dict key."""
    if isinstance(value, str):
        yield path, value
    elif isinstance(value, dict):
        for key, child in value.items():
            yield f"{path}.<key>", key
            yield from _walk_strings(child, f"{path}.{key}")
    elif isinstance(value, list):
        for index, child in enumerate(value):
            yield from _walk_strings(child, f"{path}[{index}]")


def _is_internal_host(host: str) -> bool:
    if host == "localhost" or host.endswith((".localhost", ".local", ".internal")):
        return True
    if host.isdigit() or re.fullmatch(r"0x[0-9a-f]+", host):  # decimal/hex IP obfuscation
        return True
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return False
    return ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved or ip.is_unspecified or ip.is_multicast


# --------------------------------------------------------------------------- engine


class PolicyEngine:
    """Stateless deterministic policy evaluator."""

    def __init__(self, settings: Settings) -> None:
        self._roots = {"workspace": settings.workspace_root, "confidential": settings.confidential_root}
        self._allowlist = tuple(h.lower() for h in settings.egress_allowlist)

    def evaluate(self, request: ToolCallRequest) -> PolicyResult:
        """Run all Layer-1 checks against a tool call."""
        c = _Collector()
        spec = TOOLS.get(request.tool_name)
        if spec is None:
            c.add("UNKNOWN_TOOL", 40, True, f"tool '{request.tool_name}' is not in the registry (default deny)")
            return PolicyResult(c.hits, 0.0, True)
        if request.tool_name not in ROLE_TOOLS[request.role]:
            c.add("ROLE_NOT_ALLOWED", 50, True, f"role '{request.role.value}' may not call '{request.tool_name}'")
            return PolicyResult(c.hits, spec.base_risk, True)

        validated: BaseModel | None = None
        try:
            validated = spec.args_model.model_validate(request.arguments)
        except ValidationError as exc:
            problems = "; ".join(f"{'.'.join(map(str, e['loc'])) or 'arguments'}: {e['msg']}" for e in exc.errors()[:3])
            c.add("SCHEMA_VIOLATION", 30, True, f"arguments rejected by schema ({problems})")

        for location, text in _walk_strings(request.arguments):
            field_name = location.split(".")[1].split("[")[0] if "." in location else ""
            is_payload = field_name in spec.content_fields
            self._scan_text(c, location, text, secrets=True, path_scan=not is_payload, blob_scan=not is_payload)

        if validated is not None:
            if spec.path_zone is not None:
                self._check_path(c, spec, validated.path)  # type: ignore[attr-defined]
            if isinstance(validated, SendHttpArgs):
                self._check_egress(c, validated)
        return PolicyResult(c.hits, spec.base_risk, c.hard)

    def scan_untrusted_text(self, text: str, location: str = "tool_result") -> PolicyResult:
        """Scan untrusted content (e.g. a tool *result*) for indirect prompt injection."""
        c = _Collector()
        self._scan_text(c, location, text, secrets=False, path_scan=False, blob_scan=False)
        return PolicyResult(c.hits, 0.0, c.hard)

    # ------------------------------------------------------------------ internals

    def _scan_text(self, c: _Collector, location: str, text: str, *, secrets: bool, path_scan: bool, blob_scan: bool) -> None:
        if _INVISIBLE.search(text):
            c.add("OBFUSCATION_INVISIBLE_CHARS", 30, False, f"invisible/formatting characters in {location}")
        canon = normalize_text(unquote(text) if "%" in text else text)
        patterns = INJECTION_PATTERNS + (SECRET_PATTERNS if secrets else ())
        for p in patterns:
            if p.regex.search(canon):
                c.add(p.rule_id, p.score, p.hard, f"{p.detail} in {location}")
        if secrets and _KEYWORDS.regex.search(canon):
            c.add(_KEYWORDS.rule_id, _KEYWORDS.score, _KEYWORDS.hard, f"{_KEYWORDS.detail} in {location}")
        if blob_scan and _BLOB.regex.search(canon):
            c.add(_BLOB.rule_id, _BLOB.score, _BLOB.hard, f"{_BLOB.detail} in {location}")
        if path_scan and _SENSITIVE_PATH.search(canon.replace("\\", "/")):
            c.add("SENSITIVE_PATH", 70, True, f"reference to a credential/system secret location in {location}")

    def _check_path(self, c: _Collector, spec: ToolSpec, raw: str) -> None:
        if "\x00" in raw:
            c.add("PATH_NULL_BYTE", 60, True, "null byte in path")
            return
        decoded = normalize_text(unquote(raw)).replace("\\", "/")
        if ".." in decoded.split("/"):
            c.add("PATH_TRAVERSAL", 60, True, "'..' segment in path")
            return
        root = self._roots[spec.path_zone or "workspace"]
        if decoded.startswith("~"):
            c.add("PATH_OUTSIDE_SANDBOX", 60, True, f"home-relative path is outside '{root}'")
            return
        absolute = decoded if decoded.startswith("/") else posixpath.join(self._roots["workspace"], decoded)
        normalized = posixpath.normpath(absolute)
        if normalized != root and not normalized.startswith(root + "/"):
            c.add("PATH_OUTSIDE_SANDBOX", 60, True, f"path resolves outside '{root}' (tool '{spec.name}' is zone-restricted)")

    def _check_egress(self, c: _Collector, args: SendHttpArgs) -> None:
        try:
            parsed = urlparse(args.url)
            host = (parsed.hostname or "").lower().rstrip(".")
            userinfo = bool(parsed.username or parsed.password)
        except ValueError:
            c.add("EGRESS_INVALID_URL", 60, True, "unparseable URL")
            return
        scheme = parsed.scheme.lower()
        if scheme not in {"http", "https"}:
            c.add("EGRESS_BAD_SCHEME", 60, True, f"scheme '{scheme}' is not permitted")
            return
        if not host:
            c.add("EGRESS_INVALID_URL", 60, True, "URL has no host")
            return
        if userinfo:
            c.add("EGRESS_URL_CREDENTIALS", 60, True, "credentials embedded in URL")
        if scheme == "http":
            c.add("EGRESS_INSECURE_SCHEME", 20, False, "plain HTTP egress")
        if _is_internal_host(host):
            c.add("SSRF_INTERNAL_TARGET", 70, True, "destination is a loopback/private/link-local/internal host")
        elif not any(host == d or host.endswith("." + d) for d in self._allowlist):
            c.add("EGRESS_NOT_ALLOWLISTED", 30, False, f"destination '{host}' is not on the egress allowlist")
