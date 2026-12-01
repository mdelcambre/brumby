"""PyPI publish attestations (PEP 740), compared between the stable and new release.

Attestations show that a file was uploaded by a Trusted Publisher (a CI
workflow) rather than with a long-lived API token. A project whose stable
release was attested and whose new release is not may have been published
around its CI, e.g. with a stolen token (Ultralytics 8.3.45/8.3.46). A valid
attestation does not prove the workflow itself was uncompromised.

Three checks, each a flag under [finders.attestation]:

- lost (on): an attested file type is less attested in the new release.
- publisher_changed (on): the new release is attested by another repository
  or account.
- unattested (off): any file type in the new release has unattested files,
  whatever the baseline. Off by default because roughly half of fresh PyPI
  uploads carry no attestations; for policies that expect them.

This is a comparison finder rather than an artifact or release finder so that
assess's single-release mode, which counts raw findings, never sees an
unattested release on its own. Comparison finders also only run on the PyPI
package path, the only path whose artifacts can be looked up in PyPI's
integrity API.

An artifact whose provenance is unknown (lookup failed, or not a PyPI-hosted
file) contributes nothing, so a mirror without the integrity API makes this
finder quiet rather than noisy. Old-side provenance is fetched first, and
unless unattested is on, the new side is skipped when there is nothing
attested to lose.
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


def _unattested_files(known: list[tuple[Artifact, Provenance]]) -> str:
    return ", ".join(sorted(a.filename for a, p in known if not p.attested))


def _lost(
    old_artifacts: list[Artifact], new_artifacts: list[Artifact]
) -> dict[str, tuple[str, object, object]]:
    """One result per resource (wheel, sdist format) whose attestation coverage dropped.

    Comparing like resources keeps a release that adds an unattested sdist
    format from being blamed on its wheels, and a resource missing on one side
    is left to sdist_only.
    """
    old_by_resource = _by_resource(old_artifacts)
    new_by_resource = _by_resource(new_artifacts)
    results: dict[str, tuple[str, object, object]] = {}
    for resource in sorted(old_by_resource.keys() & new_by_resource.keys()):
        old_level = _level(_known(old_by_resource[resource]))
        if not old_level:
            continue  # unknown or unattested: nothing to lose, don't fetch the new side
        new_known = _known(new_by_resource[resource])
        new_level = _level(new_known)
        if new_level is None or new_level >= old_level:
            continue
        results[resource] = (
            _NAME,
            f"{resource} {_LEVELS[old_level]}",
            f"lost: {resource} {_LEVELS[new_level]} ({_unattested_files(new_known)})",
        )
    return results


def _unattested(
    new_artifacts: list[Artifact], skip: set[str]
) -> list[tuple[str, object, object]]:
    """One result per resource of the new release with unattested files.

    Resources in skip already have a lost result, which says the same thing
    with the baseline attached; reporting both would count it twice.
    """
    results: list[tuple[str, object, object]] = []
    for resource, artifacts in sorted(_by_resource(new_artifacts).items()):
        if resource in skip:
            continue
        if files := _unattested_files(_known(artifacts)):
            results.append((_NAME, None, f"unattested: {resource} ({files})"))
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
    "release, or a different Trusted Publisher repository/account attested it "
    "(optionally: any unattested file in the new release)",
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
    lost = _lost(old_artifacts, new_artifacts) if cfg.get("lost", True) else {}
    results = list(lost.values())
    if cfg.get("unattested", False):
        results.extend(_unattested(new_artifacts, skip=set(lost)))
    if cfg.get("publisher_changed", True):
        results.extend(_publisher_changed(old_artifacts, new_artifacts))
    return results
