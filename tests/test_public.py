"""Public acceptance tests for SBOM component screening."""

from __future__ import annotations

import pytest

from sbomguard import (
    STAGES,
    compile_sbom,
    parse_purl,
    profile,
    resolve_source,
    screen,
    verdict,
    verify_integrity,
    verify_version,
)

SHA_PRIVATE = "A" * 43 + "="
SHA_PUBLIC = "B" * 43 + "="


def doc(**over):
    raw = {
        "project": "web",
        "privateRegistry": "npm.corp.example",
        "publicRegistry": "registry.npmjs.org",
        "privateScopes": ["@corp"],
        "components": [
            {"name": "@corp/lib", "version": "1.2.3", "sha512": SHA_PRIVATE,
             "registry": "npm.corp.example"},
            {"name": "lodash", "version": "4.17.21", "sha512": SHA_PUBLIC,
             "registry": "registry.npmjs.org"},
            {"name": "@corp/legacy", "version": "0.9.0", "sha512": "C" * 43 + "=",
             "registry": "registry.npmjs.org"},
        ],
    }
    raw.update(over)
    return raw


def req(**over):
    raw = {
        "purl": "pkg:npm/%40corp/lib@1.2.3",
        "registry": "npm.corp.example",
        "integrity": "sha512-" + SHA_PRIVATE,
    }
    raw.update(over)
    return raw


def test_profile_and_encoded_private_purl_is_decoded():
    front = profile()
    assert front["stages"] == list(STAGES) and len(front["stages"]) == 6
    assert front["max_components"] == 8
    assert compile_sbom(doc())["state"] == "configured"
    with pytest.raises(ValueError):
        compile_sbom(doc(privateScopes=[]))

    parsed = parse_purl(compile_sbom(doc()), req())
    assert parsed["state"] == "parsed" and parsed["name"] == "@corp/lib"
    assert screen(doc(), req(), 100)["state"] == "accepted"


def test_uppercase_scoped_name_is_refused():
    state = screen(doc(), req(purl="pkg:npm/%40Corp/lib@1.2.3"), 100)
    assert state["state"] == "skipped" and state["reason"] == "case"
    assert state["stages"] == list(STAGES[:2])


def test_prefix_names_are_not_the_approved_component():
    state = screen(doc(), req(purl="pkg:npm/%40corp/lib-extra@1.2.3"), 100)
    assert state["state"] == "skipped" and state["reason"] == "unknown"
    assert state["stages"] == list(STAGES[:3])


def test_private_scope_must_use_the_private_registry():
    state = screen(doc(), req(registry="registry.npmjs.org"), 100)
    assert state["state"] == "skipped" and state["reason"] == "registry"
    assert state["stages"] == list(STAGES[:3])


def test_version_and_integrity_must_match_exactly():
    prefix = screen(doc(), req(purl="pkg:npm/%40corp/lib@1.2.30"), 100)
    assert prefix["state"] == "skipped" and prefix["reason"] == "version"

    short_hash = screen(doc(), req(integrity="sha512-" + SHA_PRIVATE[:20]), 100)
    assert short_hash["state"] == "skipped" and short_hash["reason"] == "digest"

    ok = screen(doc(), req(), 100)
    assert ok["state"] == "accepted" and ok["stages"] == list(STAGES)
    assert ok["handle"] == "sbom_" + ok["digest"] and ok["stamp"] == 100
