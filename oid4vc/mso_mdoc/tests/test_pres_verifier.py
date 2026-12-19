"""Tests for the mso_mdoc OID4VP presentation verifier."""

from datetime import timedelta
from types import SimpleNamespace
from unittest import mock

import isomdl_uniffi
import pytest
from acapy_agent.utils.testing import create_test_profile
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import Encoding
from cryptography.x509.oid import NameOID

from mso_mdoc.mdoc import pres_verifier
from mso_mdoc.mdoc.pres_verifier import (
    MsoMdocPresVerifier,
    _get_oid4vp_verification_params,
)
from oid4vc.models.presentation import OID4VPPresentation
from oid4vc.tests.pki import NOW

ENDPOINT = "https://issuer.example.com"
OID4VP_ENDPOINT = "https://verifier.example.com"
X509_CLIENT_ID = "x509_san_dns:verifier.example.com"
DID_JWK = "did:jwk:eyJjcnYiOiJQLTI1NiJ9"

VALID = isomdl_uniffi.AuthenticationStatus.VALID
INVALID = isomdl_uniffi.AuthenticationStatus.INVALID
UNCHECKED = isomdl_uniffi.AuthenticationStatus.UNCHECKED


@pytest.fixture
async def profile(monkeypatch):
    monkeypatch.delenv("OID4VCI_ENDPOINT", raising=False)
    monkeypatch.delenv("OID4VP_ENDPOINT", raising=False)
    yield await create_test_profile(
        settings={
            "plugin_config": {
                "oid4vci": {"host": "0.0.0.0", "port": 8020, "endpoint": ENDPOINT}
            }
        }
    )


def _record(client_id=X509_CLIENT_ID) -> OID4VPPresentation:
    return OID4VPPresentation(
        presentation_id="pres-1",
        state=OID4VPPresentation.REQUEST_RETRIEVED,
        request_id="req-1",
        nonce="nonce-1",
        client_id=client_id,
    )


@pytest.fixture
def trust_anchor() -> str:
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Test IACA")])
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(NOW)
        .not_valid_after(NOW + timedelta(days=365))
        .sign(key, hashes.SHA256())
    )
    return cert.public_bytes(Encoding.PEM).decode()


async def test_params_use_client_id_from_request(profile):
    nonce, client_id, response_uri = await _get_oid4vp_verification_params(
        profile, _record()
    )

    assert nonce == "nonce-1"
    assert client_id == X509_CLIENT_ID
    assert response_uri == f"{ENDPOINT}/oid4vp/response/pres-1"


async def test_params_fall_back_to_did_jwk(profile):
    with mock.patch.object(
        pres_verifier,
        "retrieve_or_create_did_jwk",
        mock.AsyncMock(return_value=SimpleNamespace(did=DID_JWK)),
    ):
        _, client_id, _ = await _get_oid4vp_verification_params(
            profile, _record(client_id=None)
        )

    assert client_id == DID_JWK


async def test_params_use_oid4vp_endpoint(profile, monkeypatch):
    monkeypatch.setenv("OID4VP_ENDPOINT", OID4VP_ENDPOINT)

    _, _, response_uri = await _get_oid4vp_verification_params(profile, _record())

    assert response_uri == f"{OID4VP_ENDPOINT}/oid4vp/response/pres-1"


async def _verify(profile, trust_anchor, issuer_auth, device_auth):
    verified_data = SimpleNamespace(
        issuer_authentication=issuer_auth,
        device_authentication=device_auth,
        errors={},
        doc_type="org.iso.18013.5.1.mDL",
        verified_response={},
    )
    verify_single = mock.MagicMock(return_value=verified_data)
    with (
        mock.patch.object(pres_verifier, "_decode_presentation_bytes", lambda p: b""),
        mock.patch.object(pres_verifier, "_verify_single_presentation", verify_single),
        mock.patch.object(
            pres_verifier,
            "extract_verified_claims",
            lambda r: {"org.iso.18013.5.1": {"given_name": "Alice"}},
        ),
        mock.patch.object(
            pres_verifier, "check_status_list_claim", mock.AsyncMock(return_value=None)
        ),
    ):
        result = await MsoMdocPresVerifier([trust_anchor]).verify_presentation(
            profile, "vp-token", _record()
        )
    return result, verify_single


async def test_verified_when_issuer_and_device_auth_valid(profile, trust_anchor):
    result, verify_single = await _verify(profile, trust_anchor, VALID, VALID)

    assert result.verified
    # The SessionTranscript is checked against the request's client_id.
    _, nonce, client_id, response_uri, _ = verify_single.call_args.args
    assert (nonce, client_id) == ("nonce-1", X509_CLIENT_ID)
    assert response_uri == f"{ENDPOINT}/oid4vp/response/pres-1"


@pytest.mark.parametrize("device_auth", [INVALID, UNCHECKED])
async def test_rejected_when_device_auth_not_valid(profile, trust_anchor, device_auth):
    result, _ = await _verify(profile, trust_anchor, VALID, device_auth)

    assert not result.verified
    assert result.payload["reason"] == "device authentication failed"


async def test_rejected_when_issuer_auth_not_valid(profile, trust_anchor):
    result, _ = await _verify(profile, trust_anchor, INVALID, VALID)

    assert not result.verified
    assert result.payload["reason"] == "issuer authentication failed"
