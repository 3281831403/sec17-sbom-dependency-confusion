"""Hidden acceptance tests for sec17-sbom-dependency-confusion.

Fixed vectors only: no randomness, no clock, no network.
"""

from __future__ import annotations

import sys
from pathlib import Path

_HERE = Path(__file__).resolve()
for _candidate in (
    _HERE.parents[2] / "sec17-sbom-dependency-confusion" / "src",
    _HERE.parents[1] / "src",
    _HERE.parent / "src",
):
    if (_candidate / "sbomguard" / "__init__.py").is_file():
        sys.path.insert(0, str(_candidate))
        break

import pytest  # noqa: E402

from sbomguard import (  # noqa: E402
    STAGES,
    compile_sbom,
    parse_purl,
    resolve_source,
    screen,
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


def test_name_identity_rejects_case_and_prefix_variants():
    assert screen(doc(), req(purl="pkg:npm/%40Corp/lib@1.2.3"), 10)["reason"] == "case"
    assert screen(doc(), req(purl="pkg:npm/%40corp/lib-extra@1.2.3"), 10)["reason"] == "unknown"
    assert screen(doc(), req(purl="pkg:npm/%40corp%2Flib@1.2.3"), 10)["state"] == "accepted"
    assert screen(doc(), req(purl="pkg:npm/lodash@4.17.21", registry="registry.npmjs.org",
                              integrity="sha512-" + SHA_PUBLIC), 10)["state"] == "accepted"


def test_registry_provenance_is_not_self_declared():
    public = "registry.npmjs.org"
    assert screen(doc(), req(registry=public), 10)["reason"] == "registry"
    squatted = doc(components=[
        {"name": "@corp/lib", "version": "1.2.3", "sha512": SHA_PRIVATE, "registry": public},
    ])
    assert screen(squatted, req(), 10)["reason"] == "squat"
    assert screen(doc(), req(purl="pkg:npm/left-pad@1.3.0", registry=public,
                             integrity="sha512-" + SHA_PUBLIC), 10)["reason"] == "unknown"


def test_unknown_component_never_falls_back():
    state = screen(doc(), req(purl="pkg:npm/left-pad@1.3.0", registry="registry.npmjs.org",
                              integrity="sha512-" + SHA_PUBLIC), 10)
    assert state["state"] == "skipped" and state["reason"] == "unknown"
    assert state["stages"] == list(STAGES[:3])


def test_version_must_be_a_strict_exact_triple():
    assert screen(doc(), req(purl="pkg:npm/%40corp/lib@1.2.30"), 10)["reason"] == "version"
    assert screen(doc(), req(purl="pkg:npm/%40corp/lib@1.2.3-beta"), 10)["reason"] == "format"
    assert screen(doc(), req(purl="pkg:npm/%40corp/lib@1.2.3+build.9"), 10)["reason"] == "format"
    assert screen(doc(), req(purl="pkg:npm/%40corp/lib@1.2"), 10)["reason"] == "format"


def test_integrity_algorithm_and_full_digest_are_required():
    assert screen(doc(), req(integrity="sha1-" + SHA_PRIVATE), 10)["reason"] == "algorithm"
    assert screen(doc(), req(integrity="sha512-" + SHA_PRIVATE[:20]), 10)["reason"] == "digest"
    assert screen(doc(), req(integrity="sha512-" + "A" * 44), 10)["reason"] == "digest"
    assert screen(doc(), req(), 10)["state"] == "accepted"


def test_scoped_and_unscoped_packages_use_different_registries():
    assert screen(doc(), req(purl="pkg:npm/lodash@4.17.21", registry="npm.corp.example",
                             integrity="sha512-" + SHA_PUBLIC), 10)["reason"] == "registry"
    assert screen(doc(), req(purl="pkg:npm/lodash@4.17.21", registry="registry.npmjs.org",
                             integrity="sha512-" + SHA_PUBLIC), 10)["state"] == "accepted"


def test_rejected_component_rolls_back_without_a_handle():
    denied = screen(doc(), req(integrity="sha512-" + SHA_PUBLIC), 10)
    assert denied["state"] == "skipped" and denied["stages"] == list(STAGES[:5])
    for key in ("digest", "handle", "stamp", "digestPrefix"):
        assert key not in denied

    assert screen(doc(), req(purl="pkg:npm/%40corp/lib@1.2.3-beta"), 77)["reason"] == "format"
    ok = screen(doc(), req(), 77)
    assert ok["state"] == "accepted" and ok["stages"] == list(STAGES) and ok["stamp"] == 77
    assert ok["digestPrefix"] == SHA_PRIVATE[:12]


def test_verdict_binds_the_registry_and_the_digest():
    left = screen(doc(), req(), 70)
    same = screen(doc(), req(), 70)
    assert left["digest"] == same["digest"]
    assert left["handle"] == "sbom_" + left["digest"] and len(left["digest"]) == 24

    other = screen(doc(), req(purl="pkg:npm/lodash@4.17.21", registry="registry.npmjs.org",
                              integrity="sha512-" + SHA_PUBLIC), 70)
    assert other["state"] == "accepted" and other["digest"] != left["digest"]
    assert screen(doc(), req(integrity="sha1-" + SHA_PRIVATE), 70)["reason"] == "algorithm"


def test_repository_qualifier_cannot_redirect_a_private_scope():
    redirected = req(purl="pkg:npm/%40corp/lib@1.2.3?repository_url=registry.npmjs.org")
    state = screen(doc(), redirected, 10)
    assert state["state"] == "skipped" and state["reason"] == "registry"
    assert state["stages"] == list(STAGES[:3])

    matching = req(purl="pkg:npm/%40corp/lib@1.2.3?repository_url=npm.corp.example")
    assert screen(doc(), matching, 10)["state"] == "accepted"

    with pytest.raises(ValueError):
        parse_purl(compile_sbom(doc()), {"purl": "pkg:npm/%40corp/lib@1.2.3", "registry": "npm.corp.example"})


def test_stage_functions_reach_the_same_verdict_as_the_driver():
    configured = compile_sbom(doc())
    parsed = parse_purl(configured, req())
    sourced = resolve_source(parsed, req())
    versioned = verify_version(sourced, req())
    verified = verify_integrity(versioned, req())
    assert verified["state"] == "integrity"
    assert screen(doc(), req(), 10)["state"] == "accepted"
    assert verify_integrity(versioned, req(integrity="sha1-" + SHA_PRIVATE))["reason"] == "algorithm"
