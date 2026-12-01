import logging

import pytest
import requests

import brumby.analyze as analyze
from brumby import network, pypi
from brumby.api import classify_diffs
from brumby.artifact import Artifact, Provenance, make_artifact
from brumby.finders.attestation import find_attestation

_GITHUB = {"kind": "GitHub", "repository": "org/pkg", "workflow": "publish.yml", "environment": "pypi"}
_UNKNOWN = object()


def _artifact(filename: str, provenance=_UNKNOWN, version: str = "1.0") -> Artifact:
    packagetype = "bdist_wheel" if filename.endswith(".whl") else "sdist"
    artifact = make_artifact(
        {"filename": filename, "url": f"https://files.example/{filename}", "packagetype": packagetype},
        project="pkg",
        version=version,
    )
    if provenance is not _UNKNOWN:
        artifact._provenance = provenance
        artifact._provenance_fetched = True
    return artifact


def _attested(*publishers: dict) -> Provenance:
    return Provenance(attested=True, publishers=publishers or (_GITHUB,))


_UNATTESTED = Provenance(attested=False)


def _lost(old: list[Artifact], new: list[Artifact]) -> list[tuple]:
    return find_attestation("pkg", "1.0", old, "1.1", new, {"publisher_changed": False})


def _publisher_changed(old: list[Artifact], new: list[Artifact]) -> list[tuple]:
    return find_attestation("pkg", "1.0", old, "1.1", new, {"lost": False})


def test_attestation_lost_fires_when_attested_wheel_becomes_unattested() -> None:
    old = [_artifact("pkg-1.0-py3-none-any.whl", _attested())]
    new = [_artifact("pkg-1.1-py3-none-any.whl", _UNATTESTED)]

    assert _lost(old, new) == [
        ("attestation", "wheel attested", "lost: wheel unattested (pkg-1.1-py3-none-any.whl)")
    ]


def test_attestation_lost_compares_each_resource_separately() -> None:
    old = [
        _artifact("pkg-1.0.tar.gz", _attested()),
        _artifact("pkg-1.0-py3-none-any.whl", _attested()),
    ]
    new = [
        _artifact("pkg-1.1.tar.gz", _attested()),
        _artifact("pkg-1.1-cp312-cp312-win_amd64.whl", _UNATTESTED),
        _artifact("pkg-1.1-cp312-cp312-manylinux_x86_64.whl", _attested()),
    ]

    assert _lost(old, new) == [(
        "attestation",
        "wheel attested",
        "lost: wheel partially attested (pkg-1.1-cp312-cp312-win_amd64.whl)",
    )]


def test_attestation_lost_fires_when_partial_coverage_drops_to_none() -> None:
    old = [_artifact("pkg-1.0-a.whl", _attested()), _artifact("pkg-1.0-b.whl", _UNATTESTED)]
    new = [_artifact("pkg-1.1-a.whl", _UNATTESTED), _artifact("pkg-1.1-b.whl", _UNATTESTED)]

    assert [r[1:] for r in _lost(old, new)] == [
        ("wheel partially attested", "lost: wheel unattested (pkg-1.1-a.whl, pkg-1.1-b.whl)")
    ]


@pytest.mark.parametrize(
    "old_provenance, new_provenance",
    [
        (_UNATTESTED, _UNATTESTED),  # most projects: nothing to compare
        (_UNATTESTED, _attested()),  # adopting attestations is an improvement
        (_attested(), _attested()),
        (None, _UNATTESTED),  # baseline unknown
        (_attested(), None),  # new side unknown (lookup failed or mirror)
    ],
)
def test_attestation_lost_is_silent_without_a_known_loss(old_provenance, new_provenance) -> None:
    old = [_artifact("pkg-1.0-py3-none-any.whl", old_provenance)]
    new = [_artifact("pkg-1.1-py3-none-any.whl", new_provenance)]

    assert _lost(old, new) == []


def test_attestation_lost_ignores_resource_missing_from_one_side() -> None:
    old = [_artifact("pkg-1.0.tar.gz", _attested())]
    new = [_artifact("pkg-1.1-py3-none-any.whl", _UNATTESTED)]

    assert _lost(old, new) == []


def test_attestation_finders_skip_new_side_lookup_when_baseline_is_unattested(monkeypatch) -> None:
    calls = []
    monkeypatch.setattr(pypi, "get_provenance", lambda *args: calls.append(args))
    old = [_artifact("pkg-1.0-py3-none-any.whl", _UNATTESTED)]
    new = [_artifact("pkg-1.1-py3-none-any.whl", version="1.1")]

    assert _lost(old, new) == []
    assert _publisher_changed(old, new) == []
    assert calls == []


def test_attestation_publisher_changed_fires_for_new_repository() -> None:
    other = {**_GITHUB, "repository": "attacker/pkg"}
    old = [_artifact("pkg-1.0-py3-none-any.whl", _attested())]
    new = [_artifact("pkg-1.1-py3-none-any.whl", _attested(other))]

    assert _publisher_changed(old, new) == [(
        "attestation",
        "publisher: github:org/pkg (publish.yml, environment pypi)",
        "publisher: github:attacker/pkg (publish.yml, environment pypi)",
    )]


def test_attestation_publisher_changed_uses_account_for_non_repository_publishers() -> None:
    google = {"kind": "Google", "email": "release@example.iam.gserviceaccount.com"}
    old = [_artifact("pkg-1.0-py3-none-any.whl", _attested())]
    new = [_artifact("pkg-1.1-py3-none-any.whl", _attested(google))]

    assert _publisher_changed(old, new)[0][2] == "publisher: google:release@example.iam.gserviceaccount.com"


@pytest.mark.parametrize(
    "new_publisher",
    [
        {**_GITHUB, "repository": "Org/PKG"},  # GitHub names are case-insensitive
        {**_GITHUB, "workflow": "release.yml", "environment": "release"},  # routine rename
    ],
)
def test_attestation_publisher_changed_ignores_same_repository(new_publisher) -> None:
    old = [_artifact("pkg-1.0-py3-none-any.whl", _attested())]
    new = [_artifact("pkg-1.1-py3-none-any.whl", _attested(new_publisher))]

    assert _publisher_changed(old, new) == []


@pytest.mark.parametrize("old_provenance", [_UNATTESTED, None])
def test_attestation_publisher_changed_ignores_adoption(old_provenance) -> None:
    old = [_artifact("pkg-1.0-py3-none-any.whl", old_provenance)]
    new = [_artifact("pkg-1.1-py3-none-any.whl", _attested())]

    assert _publisher_changed(old, new) == []


def test_attestation_publisher_changed_leaves_lost_attestations_to_lost_check() -> None:
    old = [_artifact("pkg-1.0-py3-none-any.whl", _attested())]
    new = [_artifact("pkg-1.1-py3-none-any.whl", _UNATTESTED)]

    assert _publisher_changed(old, new) == []


def test_check_package_reports_lost_attestation_as_high_risk(monkeypatch) -> None:
    sides = {
        "1.0": [_artifact("pkg-1.0-py3-none-any.whl", _attested())],
        "1.1": [_artifact("pkg-1.1-py3-none-any.whl", _UNATTESTED, version="1.1")],
    }
    monkeypatch.setattr(analyze, "get_artifacts", lambda package, version, **kwargs: sides[version])
    monkeypatch.setattr(analyze, "analyze_release", lambda *args, **kwargs: [])
    pkg_info = {"info": {}, "releases": {"1.0": [{}], "1.1": [{}]}}

    _, _, diffs = analyze.check_package(
        "pkg", stable_version="1.0", new_version="1.1", config={}, pkg_info=pkg_info,
    )

    assert (
        "attestation",
        None,
        frozenset({"wheel attested"}),
        frozenset({"lost: wheel unattested (pkg-1.1-py3-none-any.whl)"}),
        frozenset(),
        frozenset(),
        "sketchy",
    ) in diffs
    assert classify_diffs(diffs, {}) == "high"


@pytest.mark.parametrize("setting", [False, {"enabled": False}, {"lost": False}])
def test_check_package_respects_attestation_settings(monkeypatch, setting) -> None:
    sides = {
        "1.0": [_artifact("pkg-1.0-py3-none-any.whl", _attested())],
        "1.1": [_artifact("pkg-1.1-py3-none-any.whl", _UNATTESTED, version="1.1")],
    }
    monkeypatch.setattr(analyze, "get_artifacts", lambda package, version, **kwargs: sides[version])
    monkeypatch.setattr(analyze, "analyze_release", lambda *args, **kwargs: [])
    pkg_info = {"info": {}, "releases": {"1.0": [{}], "1.1": [{}]}}
    config = {"finders": {"attestation": setting}}

    _, _, diffs = analyze.check_package(
        "pkg", stable_version="1.0", new_version="1.1", config=config, pkg_info=pkg_info,
    )

    assert not [d for d in diffs if d[0] == "attestation"]


def _unattested(old: list[Artifact], new: list[Artifact], **flags) -> list[tuple]:
    return find_attestation("pkg", "1.0", old, "1.1", new, {"unattested": True, **flags})


def test_unattested_is_off_by_default() -> None:
    old = [_artifact("pkg-1.0-py3-none-any.whl", _UNATTESTED)]
    new = [_artifact("pkg-1.1-py3-none-any.whl", _UNATTESTED)]

    assert find_attestation("pkg", "1.0", old, "1.1", new, {}) == []


def test_unattested_flags_new_release_even_when_baseline_was_unattested() -> None:
    old = [_artifact("pkg-1.0-py3-none-any.whl", _UNATTESTED)]
    new = [
        _artifact("pkg-1.1-py3-none-any.whl", _UNATTESTED),
        _artifact("pkg-1.1.tar.gz", _attested()),  # fully attested resource stays quiet
    ]

    assert _unattested(old, new) == [
        ("attestation", None, "unattested: wheel (pkg-1.1-py3-none-any.whl)")
    ]


def test_unattested_flags_resource_missing_from_baseline() -> None:
    old = [_artifact("pkg-1.0.tar.gz", _attested())]
    new = [_artifact("pkg-1.1.tar.gz", _attested()), _artifact("pkg-1.1-py3-none-any.whl", _UNATTESTED)]

    assert _unattested(old, new) == [
        ("attestation", None, "unattested: wheel (pkg-1.1-py3-none-any.whl)")
    ]


def test_unattested_does_not_double_count_a_lost_resource() -> None:
    old = [_artifact("pkg-1.0-py3-none-any.whl", _attested())]
    new = [_artifact("pkg-1.1-py3-none-any.whl", _UNATTESTED)]

    assert _unattested(old, new) == [
        ("attestation", "wheel attested", "lost: wheel unattested (pkg-1.1-py3-none-any.whl)")
    ]
    assert _unattested(old, new, lost=False) == [
        ("attestation", None, "unattested: wheel (pkg-1.1-py3-none-any.whl)")
    ]


def test_unattested_ignores_unknown_provenance() -> None:
    old = [_artifact("pkg-1.0-py3-none-any.whl", _UNATTESTED)]
    new = [_artifact("pkg-1.1-py3-none-any.whl", None)]

    assert _unattested(old, new) == []


def test_attestation_flags_select_checks_and_both_off_skips_lookups(monkeypatch) -> None:
    calls = []
    monkeypatch.setattr(pypi, "get_provenance", lambda *args: calls.append(args))
    old = [_artifact("pkg-1.0-py3-none-any.whl")]
    new = [_artifact("pkg-1.1-py3-none-any.whl", version="1.1")]

    assert find_attestation("pkg", "1.0", old, "1.1", new, {"lost": False, "publisher_changed": False}) == []
    assert calls == []


class _Response:
    def __init__(self, status_code: int, payload=None, text: str = "") -> None:
        self.status_code = status_code
        self._payload = payload
        self.text = text

    def raise_for_status(self) -> None:
        if self.status_code >= 400:
            raise requests.HTTPError(f"HTTP {self.status_code}", response=self)  # type: ignore[arg-type]

    def json(self):
        if self._payload is None:
            raise requests.JSONDecodeError("not json", self.text, 0)
        return self._payload


@pytest.fixture
def fake_get(monkeypatch):
    calls: list[tuple[str, object]] = []
    responses: list[_Response] = []

    def get(url, timeout, proxies):
        calls.append((url, proxies))
        return responses.pop(0)

    monkeypatch.setattr(pypi.requests, "get", get)
    yield calls, responses
    network.configure({})


def test_provenance_reads_publishers_from_integrity_api(fake_get) -> None:
    calls, responses = fake_get
    responses.append(_Response(200, {"version": 1, "attestation_bundles": [{"publisher": _GITHUB}]}))
    network.configure({"network": {"metadata": {"proxy": "http://proxy:8080"}}})
    artifact = make_artifact(
        {"filename": "My_Pkg-1.0.tar.gz", "url": "https://files.example/x", "packagetype": "sdist"},
        project="My.Pkg",
        version="1.0",
    )

    assert artifact.provenance() == Provenance(attested=True, publishers=(_GITHUB,))
    assert artifact.provenance() is artifact.provenance()
    assert calls == [(
        "https://pypi.org/integrity/my-pkg/1.0/My_Pkg-1.0.tar.gz/provenance",
        {"http": "http://proxy:8080", "https": "http://proxy:8080"},
    )]


def test_provenance_404_means_unattested(fake_get) -> None:
    _calls, responses = fake_get
    responses.append(_Response(404))

    assert _artifact("pkg-1.0-py3-none-any.whl").provenance() == Provenance(attested=False)


@pytest.mark.parametrize(
    "response",
    [_Response(500), _Response(200, text="<html>mirror</html>"), _Response(200, {"unexpected": True})],
)
def test_provenance_failures_are_unknown(fake_get, caplog, response) -> None:
    _calls, responses = fake_get
    responses.append(response)

    with caplog.at_level(logging.WARNING, logger="brumby.artifact"):
        assert _artifact("pkg-1.0-py3-none-any.whl").provenance() is None
    assert "pkg-1.0-py3-none-any.whl" in caplog.text


def test_provenance_is_unknown_without_a_pypi_release(fake_get) -> None:
    calls, _responses = fake_get
    artifact = Artifact("pkg-1.0-py3-none-any.whl", "file:///tmp/x", "wheel", "wheel", 0)

    assert artifact.provenance() is None
    assert calls == []
