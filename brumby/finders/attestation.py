"""PyPI publish attestations (PEP 740), compared between the stable and new release.

Attestations show that a file was uploaded by a Trusted Publisher (a CI
workflow) rather than with a long-lived API token. Most projects have none, so
only a change is a signal: a project whose stable release was attested and
whose new release is not may have been published around its CI, e.g. with a
stolen token. A valid attestation does not prove the workflow itself was
uncompromised.

This is a comparison finder rather than an artifact or release finder because
the signal only means something relative to a baseline: an unattested single
release is ordinary, and assess's single-release mode counts raw findings.
Comparison finders also only run on the PyPI package path, the only path whose
artifacts can be looked up in PyPI's integrity API.

An artifact whose provenance is unknown (lookup failed, or not a PyPI-hosted
file) contributes nothing, so a mirror without the integrity API makes this
finder quiet rather than noisy. Old-side provenance is fetched first and the
new side is skipped when there is nothing attested to lose.
"""

from collections import defaultdict
from typing import Any

from ..artifact import Artifact, Provenance
from ..registry import register

_NAME = "attestation"
_LEVELS = ("unattested", "partially attested", "attested")

# Publisher fields that identify who may publish. The workflow file and
# environment are deliberately left out: renaming either is routine, and the
# repository (or account) is what an attacker would have to swap.
_IDENTITY_KEYS = ("repository", "email", "project_id")


def _by_resource(artifacts: list[Artifact]) -> dict[str, list[Artifact]]:
    grouped: dict[str, list[Artifact]] = defaultdict(list)
    for artifact in artifacts:
        grouped[artifact.resource].append(artifact)
    return grouped


def _known(artifacts: list[Artifact]) -> list[tuple[Artifact, Provenance]]:
    return [(a, p) for a in artifacts if (p := a.provenance()) is not None]


def _level(known: list[tuple[Artifact, Provenance]]) -> int | None:
    """2 = every known file attested, 1 = some, 0 = none, None = nothing known."""
    if not known:
        return None
    attested = sum(p.attested for _a, p in known)
    if attested == len(known):
        return 2
    return 1 if attested else 0


def _lost(old_artifacts: list[Artifact], new_artifacts: list[Artifact]) -> list[tuple[str, object, object]]:
    """One result per resource (wheel, sdist format) whose attestation coverage dropped.

    Comparing like resources keeps a release that adds an unattested sdist
    format from being blamed on its wheels, and a resource missing on one side
    is left to sdist_only.
    """
    old_by_resource = _by_resource(old_artifacts)
    new_by_resource = _by_resource(new_artifacts)
    results: list[tuple[str, object, object]] = []
    for resource in sorted(old_by_resource.keys() & new_by_resource.keys()):
        old_level = _level(_known(old_by_resource[resource]))
        if not old_level:
            continue  # unknown or unattested: nothing to lose, don't fetch the new side
        new_known = _known(new_by_resource[resource])
        new_level = _level(new_known)
        if new_level is None or new_level >= old_level:
            continue
        unattested = ", ".join(sorted(a.filename for a, p in new_known if not p.attested))
        results.append((
            _NAME,
            f"{resource} {_LEVELS[old_level]}",
            f"lost: {resource} {_LEVELS[new_level]} ({unattested})",
        ))
    return results


def _publishers(artifacts: list[Artifact]) -> list[dict[str, Any]]:
    return [pub for _a, p in _known(artifacts) for pub in p.publishers]


def _identity(publisher: dict[str, Any]) -> str:
    kind = str(publisher.get("kind") or "unknown")
    for key in _IDENTITY_KEYS:
        if value := publisher.get(key):
            return f"{kind}:{value}".lower()
    return kind.lower()


def _describe(publisher: dict[str, Any]) -> str:
    text = _identity(publisher)
    if workflow := publisher.get("workflow") or publisher.get("workflow_filepath"):
        text += f" ({workflow}"
        if environment := publisher.get("environment"):
            text += f", environment {environment}"
        text += ")"
    return text


def _publisher_changed(
    old_artifacts: list[Artifact], new_artifacts: list[Artifact]
) -> list[tuple[str, object, object]]:
    """A result when the new release names a publisher identity the stable release didn't.

    Requires attestations on both sides: adopting attestations is not a
    change of publisher, and dropping them entirely is the lost check's job.
    """
    old_publishers = _publishers(old_artifacts)
    if not old_publishers:
        return []
    new_publishers = _publishers(new_artifacts)
    old_identities = {_identity(p) for p in old_publishers}
    added = sorted({_describe(p) for p in new_publishers if _identity(p) not in old_identities})
    if not added:
        return []
    old_text = ", ".join(sorted({_describe(p) for p in old_publishers}))
    return [(_NAME, f"publisher: {old_text}", f"publisher: {', '.join(added)}")]


@register(
    _NAME,
    "PyPI publish attestations got worse: a file type attested in stable is unattested in the new "
    "release, or a different Trusted Publisher repository/account attested it",
    kind="sketchy",
    scope="comparison",
)
def find_attestation(
    pkg: str,
    old_ver: str,
    old_artifacts: list[Artifact],
    new_ver: str,
    new_artifacts: list[Artifact],
    cfg: dict,
) -> list[tuple[str, object, object]]:
    results: list[tuple[str, object, object]] = []
    if cfg.get("lost", True):
        results.extend(_lost(old_artifacts, new_artifacts))
    if cfg.get("publisher_changed", True):
        results.extend(_publisher_changed(old_artifacts, new_artifacts))
    return results
