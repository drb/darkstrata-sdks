"""
Tests for exposed secrets: the /stix/secrets client (keyset cursor, 403),
secret-alert tagging, and the darkstrata:stix:secret field extractions.
"""

from __future__ import annotations

import configparser
import copy
import logging
import re
from pathlib import Path
from typing import Any
from unittest.mock import MagicMock

import pytest
import requests
import responses
from responses import matchers

DEFAULT_DIR = Path(__file__).parent.parent / "package" / "default"
SECRET_STANZA = "darkstrata:stix:secret"


def _page(bundle: dict[str, Any], ids: list[str]) -> dict[str, Any]:
    out = copy.deepcopy(bundle)
    out["objects"] = [o for o in out["objects"] if o["type"] != "indicator" or o["id"] in ids]
    return out


class TestFetchSecrets:
    @pytest.fixture(autouse=True)
    def setup(self, mock_splunk_libs: dict[str, MagicMock], api_base_url: str, api_key: str) -> None:
        from darkstrata_inputs import DarkStrataAPIClient

        self.client = DarkStrataAPIClient(api_base_url=api_base_url, api_key=api_key, logger=logging.getLogger("t"))
        self.url = f"{api_base_url}/stix/secrets"

    @responses.activate
    def test_pages_by_cursor_until_has_more_false(self, sample_secret_bundle: dict[str, Any]) -> None:
        responses.add(
            responses.GET,
            self.url,
            json=_page(sample_secret_bundle, ["indicator--secret-1"]),
            headers={"X-Next-Cursor": "c1", "X-Has-More": "true"},
            match=[matchers.query_param_matcher({"format": "stix21", "limit": "500"})],
        )
        responses.add(
            responses.GET,
            self.url,
            json=_page(sample_secret_bundle, ["indicator--secret-2"]),
            headers={"X-Next-Cursor": "c2", "X-Has-More": "false"},
            match=[matchers.query_param_matcher({"format": "stix21", "limit": "500", "cursor": "c1"})],
        )

        pages = list(self.client.fetch_secrets())

        # Indicators only (the extension-definition is dropped), cursor per page
        assert [([i["id"] for i in inds], cur) for inds, cur in pages] == [
            (["indicator--secret-1"], "c1"),
            (["indicator--secret-2"], "c2"),
        ]

    @responses.activate
    def test_resumes_from_cursor_and_stops_on_stuck_cursor(self) -> None:
        responses.add(
            responses.GET,
            self.url,
            json={"type": "bundle", "objects": []},
            # Misbehaving server: has_more but the cursor never moves
            headers={"X-Next-Cursor": "c9", "X-Has-More": "true"},
            match=[matchers.query_param_matcher({"format": "stix21", "limit": "500", "cursor": "c9"})],
        )

        pages = list(self.client.fetch_secrets(cursor="c9"))

        assert pages == [([], "c9")]
        assert len(responses.calls) == 1

    @responses.activate
    def test_403_raises_http_error(self) -> None:
        responses.add(responses.GET, self.url, json={"message": "not on plan"}, status=403)

        with pytest.raises(requests.exceptions.HTTPError) as exc:
            list(self.client.fetch_secrets())
        assert exc.value.response.status_code == 403


class TestMarkSecretAlert:
    @pytest.fixture(autouse=True)
    def setup(self, mock_splunk_libs: dict[str, MagicMock]) -> None:
        from darkstrata_inputs import mark_secret_alert

        self.mark = mark_secret_alert

    def test_secret_alert_is_tagged(self, sample_stix_bundle: dict[str, Any]) -> None:
        bundle = copy.deepcopy(sample_stix_bundle)
        bundle["objects"][1]["name"] = "2 exposed secrets found on infected staff machines"

        assert self.mark(bundle) is True
        assert bundle["x_darkstrata_source"] == "SECRET"
        observed = [o for o in bundle["objects"] if o["type"] == "observed-data"]
        assert observed and all(o["x_darkstrata_source"] == "SECRET" for o in observed)

    def test_credential_alert_untouched(self, sample_stix_bundle: dict[str, Any]) -> None:
        bundle = copy.deepcopy(sample_stix_bundle)

        assert self.mark(bundle) is False
        assert bundle == sample_stix_bundle


# --- field extractions -------------------------------------------------------


def _props_stanza() -> dict[str, str]:
    parser = configparser.ConfigParser(
        interpolation=None, strict=False, comment_prefixes=("#",), inline_comment_prefixes=None, allow_no_value=True
    )
    parser.optionxform = str  # type: ignore[assignment,method-assign]
    parser.read_string((DEFAULT_DIR / "props.conf").read_text().replace("\\\n", " "))
    return dict(parser[SECRET_STANZA])


def _spath(obj: Any, path: str) -> Any:
    for part in path.split("."):
        obj = obj.get(part) if isinstance(obj, dict) else None
    return obj


def _eval_spath_fields(indicator: dict[str, Any]) -> dict[str, Any]:
    """Resolve every EVAL-x = ...spath(_raw, "path")... in the stanza against the indicator."""
    out: dict[str, Any] = {}
    for key, value in _props_stanza().items():
        m = re.search(r'spath\(_raw, "([^"]+)"\)', value or "")
        if key.startswith("EVAL-") and m:
            out[key[len("EVAL-") :]] = _spath(indicator, m.group(1))
    return out


def test_secret_fields_resolve(sample_secret_bundle: dict[str, Any]) -> None:
    indicator = sample_secret_bundle["objects"][1]
    fields = _eval_spath_fields(indicator)

    assert fields["secret_provider"] == "aws"
    assert fields["secret_type"] == "access_key"
    assert fields["secret_hint"].startswith("AKIA") and fields["secret_hint"].endswith("WXYZ")
    assert fields["file_path"] == "Users/dev/.aws/credentials"
    assert fields["asset_hostname"] == fields["dest"] == "example.com"
    assert fields["source_type"] == "SECRET"  # lower() in Splunk gives "secret"


def test_staff_login_from_pattern(sample_secret_bundle: dict[str, Any]) -> None:
    stanza = _props_stanza()
    assert stanza["EVAL-user"] == """mvindex(split(pattern, "'"), 1)"""
    pattern = sample_secret_bundle["objects"][1]["pattern"]
    assert pattern.split("'")[1] == "dev@example.com"


def test_mitre_and_severity(sample_secret_bundle: dict[str, Any]) -> None:
    stanza = _props_stanza()
    assert stanza["REPORT-severity"] == "darkstrata_extract_severity"
    # The eval keeps ATT&CK ids and drops other external ids (the alert reference)
    tech = re.search(r'match\([^,]+, "([^"]+)"\)', stanza["EVAL-mitre_technique_id"])
    assert tech
    ids = [r["external_id"] for o in sample_secret_bundle["objects"][1:] for r in o["external_references"]]
    assert sorted({i for i in ids if re.match(tech.group(1), i)}) == ["T1552.001", "T1552.004"]
