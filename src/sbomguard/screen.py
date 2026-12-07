"""SBOM component screening over six ordered stages.

A declared component is parsed from its purl, resolved against the approved
component list and the scope-to-registry policy, matched on an exact version,
checked on the full sha512 integrity, and only then accepted.
"""

from __future__ import annotations

import hashlib
import re
from urllib.parse import unquote

ERROR = "invalid component request"
STAGES = ("sbom", "purl", "source", "version", "integrity", "verdict")
MAX_COMPONENTS = 8
DNS = re.compile(r"^[a-z0-9]([-a-z0-9.]*[a-z0-9])?$")
NAME = re.compile(r"^(@[a-z0-9-]{2,16}/)?[a-z0-9][a-z0-9._-]{0,40}$")
SCOPE = re.compile(r"^@[a-z0-9-]{2,16}$")
VERSION = re.compile(r"^[0-9]+\.[0-9]+\.[0-9]+$")
SHA = re.compile(r"^[A-Za-z0-9+/]{16,44}={0,2}$")
PURL = re.compile(
    r"^pkg:npm/(?P<path>[^@?]+)@(?P<version>[^?]+)(\?repository_url=(?P<url>[^&]+))?$"
)

def _fail():
    raise ValueError(ERROR)


def _text(value, limit, low=1):
    if not isinstance(value, str) or not value.isascii():
        _fail()
    if not low <= len(value) <= limit:
        _fail()
    return value


def _int(value, low, high):
    if isinstance(value, bool) or not isinstance(value, int):
        _fail()
    if not low <= value <= high:
        _fail()
    return value


def _items(value, low, high):
    if not isinstance(value, list) or not low <= len(value) <= high:
        _fail()
    return value


def _exact(value, keys):
    if not isinstance(value, dict) or set(value) != set(keys):
        _fail()
    return value


def _skip(stage, reason):
    return {
        "state": "skipped",
        "stage": stage,
        "stages": list(STAGES[: STAGES.index(stage) + 1]),
        "allowed": False,
        "reason": reason,
    }


def _rejected(stage, reason):
    return {
        "state": "rejected",
        "stage": stage,
        "stages": list(STAGES[: STAGES.index(stage) + 1]),
        "allowed": False,
        "reason": reason,
    }

def profile():
    """Report the stage order and the numeric bounds of the screening."""
    return {
        "stages": list(STAGES),
        "max_components": MAX_COMPONENTS,
    }


def compile_sbom(document):
    """Validate the scope table, the registries and the approved components."""
    raw = _exact(document, ("project", "privateRegistry", "publicRegistry", "privateScopes", "components"))
    project = _text(raw["project"], 63)
    if DNS.match(project) is None:
        _fail()
    private_registry = _text(raw["privateRegistry"], 63)
    public_registry = _text(raw["publicRegistry"], 63)
    if DNS.match(private_registry) is None or DNS.match(public_registry) is None:
        _fail()
    if private_registry == public_registry:
        _fail()
    scopes = []
    for item in _items(raw["privateScopes"], 1, 4):
        if not isinstance(item, str) or SCOPE.match(item) is None or item in scopes:
            _fail()
        scopes.append(item)
    components = []
    for item in _items(raw["components"], 1, MAX_COMPONENTS):
        entry = _exact(item, ("name", "version", "sha512", "registry"))
        name = _text(entry["name"], 80)
        if NAME.match(name) is None:
            _fail()
        version = _text(entry["version"], 32)
        if VERSION.match(version) is None:
            _fail()
        sha = _text(entry["sha512"], 44, 16)
        if SHA.match(sha) is None:
            _fail()
        if entry["registry"] not in (private_registry, public_registry):
            _fail()
        if any(seen["name"] == name for seen in components):
            _fail()
        components.append({"name": name, "version": version, "sha512": sha, "registry": entry["registry"]})
    return {
        "state": "configured",
        "stage": "sbom",
        "stages": list(STAGES[:1]),
        "allowed": False,
        "project": project,
        "privateRegistry": private_registry,
        "publicRegistry": public_registry,
        "privateScopes": scopes,
        "components": components,
    }


def _request(raw):
    body = _exact(raw, ("purl", "registry", "integrity"))
    purl = _text(body["purl"], 200)
    registry = _text(body["registry"], 63)
    if DNS.match(registry) is None:
        _fail()
    integrity = _text(body["integrity"], 64, 8)
    return {"purl": purl, "registry": registry, "integrity": integrity}


def parse_purl(configured, request):
    """Decode the purl path, reject uppercase names and keep the qualifier."""
    if configured.get("state") != "configured":
        return configured
    body = _request(request)
    match = PURL.match(body["purl"])
    if match is None:
        return _skip("purl", "purl")
    name = unquote(match.group("path"))
    if name != name.lower():
        return _skip("purl", "case")
    if NAME.match(name) is None:
        return _skip("purl", "name")
    state = dict(configured)
    state.update(
        {
            "state": "parsed",
            "stage": "purl",
            "stages": list(STAGES[:2]),
            "name": name,
            "version": match.group("version"),
            "qualifier": unquote(match.group("url") or ""),
            "request": body,
        }
    )
    return state


def resolve_source(parsed, request):
    """Require the declared registry and refuse a scope squat or a fallback."""
    if parsed.get("state") != "parsed":
        return parsed
    body = _request(request)
    name = parsed["name"]
    scope = name.split("/")[0] if "/" in name else ""
    required = parsed["privateRegistry"] if scope in parsed["privateScopes"] else parsed["publicRegistry"]
    if parsed["qualifier"] and parsed["qualifier"] != required:
        return _skip("source", "registry")
    if body["registry"] != required:
        return _skip("source", "registry")
    chosen = None
    for component in parsed["components"]:
        if component["name"] == name:
            chosen = component
            break
    if chosen is None:
        return _skip("source", "unknown")
    if chosen["registry"] != required:
        return _skip("source", "squat")
    state = dict(parsed)
    state.update(
        {
            "state": "sourced",
            "stage": "source",
            "stages": list(STAGES[:3]),
            "required": required,
            "component": chosen,
        }
    )
    return state


def verify_version(sourced, request):
    """Compare the declared version with the approved one, exactly."""
    if sourced.get("state") != "sourced":
        return sourced
    _request(request)
    wanted = sourced["version"]
    if not VERSION.match(wanted):
        return _skip("version", "format")
    if wanted != sourced["component"]["version"]:
        return _skip("version", "version")
    state = dict(sourced)
    state.update({"state": "versioned", "stage": "version", "stages": list(STAGES[:4])})
    return state


def verify_integrity(versioned, request):
    """Require the sha512 algorithm and the whole approved digest."""
    if versioned.get("state") != "versioned":
        return versioned
    body = _request(request)
    if not body["integrity"].startswith("sha512-"):
        return _skip("integrity", "algorithm")
    digest = body["integrity"][7:]
    if len(digest) != len(versioned["component"]["sha512"]):
        return _skip("integrity", "digest")
    if digest != versioned["component"]["sha512"]:
        return _skip("integrity", "digest")
    state = dict(versioned)
    state.update(
        {
            "state": "integrity",
            "stage": "integrity",
            "stages": list(STAGES[:5]),
            "digestPrefix": digest[:12],
        }
    )
    return state


def verdict(integrity, now):
    """Bind an accepted component to a digest and a handle."""
    if integrity.get("state") != "integrity":
        return integrity
    stamp = _int(now, 0, 10 ** 9)
    material = "|".join(
        [
            integrity["project"],
            integrity["name"],
            integrity["version"],
            integrity["required"],
            integrity["digestPrefix"],
        ]
    )
    digest = hashlib.sha256(material.encode("ascii")).hexdigest()[:24]
    state = dict(integrity)
    state.update(
        {
            "state": "accepted",
            "stage": "verdict",
            "stages": list(STAGES),
            "allowed": True,
            "digest": digest,
            "handle": "sbom_" + digest,
            "stamp": stamp,
        }
    )
    return state


def screen(document, request, now):
    """Drive sbom, purl, source, version, integrity and verdict."""
    try:
        configured = compile_sbom(document)
    except (ValueError, TypeError, KeyError):
        return _rejected("sbom", "malformed_sbom")
    try:
        parsed = parse_purl(configured, request)
    except (ValueError, TypeError, KeyError):
        return _rejected("purl", "malformed_purl")
    if parsed["state"] != "parsed":
        return parsed
    try:
        sourced = resolve_source(parsed, request)
    except (ValueError, TypeError, KeyError):
        return _rejected("source", "malformed_source")
    if sourced["state"] != "sourced":
        return sourced
    try:
        versioned = verify_version(sourced, request)
    except (ValueError, TypeError, KeyError):
        return _rejected("version", "malformed_version")
    if versioned["state"] != "versioned":
        return versioned
    try:
        verified = verify_integrity(versioned, request)
    except (ValueError, TypeError, KeyError):
        return _rejected("integrity", "malformed_integrity")
    if verified["state"] != "integrity":
        return verified
    try:
        return verdict(verified, now)
    except (ValueError, TypeError):
        return _rejected("verdict", "malformed_verdict")
