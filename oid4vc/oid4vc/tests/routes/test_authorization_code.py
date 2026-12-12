"""Authorization code grant: offers, exchange creation and the credential endpoint."""

import json
from inspect import unwrap
from unittest.mock import AsyncMock, MagicMock

import pytest
from acapy_agent.storage.error import StorageNotFoundError
from aiohttp import web

from oid4vc.auth_providers import AccessTokenResult, AuthServerProvider
from oid4vc.auth_providers.registry import AuthServerRegistry, default_registry
from oid4vc.cred_processor import CredProcessors
from oid4vc.models.exchange import OID4VCIExchangeRecord
from oid4vc.models.issuer_config import IssuerConfiguration
from oid4vc.models.supported_cred import SupportedCredential
from oid4vc.public_routes import credential as credential_module
from oid4vc.public_routes.credential import issue_cred
from oid4vc.routes.exchange import create_exchange, credential_refresh
from oid4vc.routes.issuer_config import put_issuer_configuration
from oid4vc.routes.helpers import _parse_cred_offer
from oid4vc.utils import get_wallet_id

AUTHZ = OID4VCIExchangeRecord.GRANT_AUTHORIZATION_CODE
PRE_AUTH = OID4VCIExchangeRecord.GRANT_PRE_AUTHORIZED_CODE
SCOPE = "my_cred"
IDENTITY = {"email": "alice@example.org"}


# A scope the test authorization server gives every token
SERVER_SCOPE = "as_default"


class AuthzCodeProvider(AuthServerProvider):
    """An authorization server that supports the authorization code grant."""

    type = "authz-test"
    supports_authorization_code = True

    def reserved_scopes(self, ctx):
        return frozenset({SERVER_SCOPE})


async def _use_auth_server(profile, type_: str):
    servers = [{"type": type_, "public_url": "https://as.example"}]
    async with profile.session() as session:
        try:
            config = await IssuerConfiguration.retrieve_by_id(
                session, get_wallet_id(profile)
            )
            config.authorization_servers = servers
        except StorageNotFoundError:
            config = IssuerConfiguration(
                configuration_id=get_wallet_id(profile),
                new_with_id=True,
                authorization_servers=servers,
            )
        await config.save(session)


@pytest.fixture
async def authz_server(profile):
    registry = default_registry()
    registry.register(AuthzCodeProvider())
    profile.context.injector.bind_instance(AuthServerRegistry, registry)
    await _use_auth_server(profile, AuthzCodeProvider.type)


@pytest.fixture
async def supported(profile):
    record = SupportedCredential(
        format="jwt_vc_json",
        identifier="MyCred",
        scope=SCOPE,
        vc_additional_data={"type": ["VerifiableCredential", "MyCred"]},
    )
    async with profile.session() as session:
        await record.save(session)
    return record


def _body(supported, **extra):
    return {
        "supported_cred_id": supported.supported_cred_id,
        "credential_subject": {"name": "alice"},
        "verification_method": "did:example:issuer#key-1",
        **extra,
    }


async def _authz_exchange(dummy_request, supported, **extra):
    extra.setdefault("expected_identity", dict(IDENTITY))
    body = _body(supported, grant=AUTHZ, **extra)
    return await create_exchange(dummy_request(json_data=body))


# Exchange creation


async def test_create_authorization_code_exchange(authz_server, supported, dummy_request):
    record = await _authz_exchange(dummy_request, supported)
    assert record.grant == AUTHZ
    assert record.expected_identity == IDENTITY
    assert record.issuer_state is None  # made with the offer


async def test_create_defaults_to_pre_authorized_code(supported, dummy_request):
    record = await create_exchange(dummy_request(json_data=_body(supported)))
    assert record.grant == PRE_AUTH
    assert not record.is_authorization_code


@pytest.mark.parametrize(
    "extra, reason",
    [
        ({"grant": AUTHZ}, "expected_identity"),
        ({"grant": AUTHZ, "expected_identity": {}}, "expected_identity"),
        ({"grant": AUTHZ, "expected_identity": IDENTITY, "pin": "1234"}, "pin"),
        ({"expected_identity": IDENTITY}, "authorization_code"),
        ({"grant": "implicit"}, "grant must be one of"),
    ],
)
async def test_create_rejects_invalid_grant_settings(
    authz_server, supported, dummy_request, extra, reason
):
    with pytest.raises(web.HTTPBadRequest) as exc:
        await create_exchange(dummy_request(json_data=_body(supported, **extra)))
    assert reason in exc.value.reason


async def test_create_requires_scope(authz_server, profile, supported, dummy_request):
    supported.scope = None
    async with profile.session() as session:
        await supported.save(session)
    with pytest.raises(web.HTTPBadRequest) as exc:
        await _authz_exchange(dummy_request, supported)
    assert "no scope" in exc.value.reason


async def test_create_rejects_scope_the_server_reserves(
    authz_server, profile, supported, dummy_request
):
    # Made while another authorization server was in use
    supported.scope = SERVER_SCOPE
    async with profile.session() as session:
        await supported.save(session)
    with pytest.raises(web.HTTPBadRequest) as exc:
        await _authz_exchange(dummy_request, supported)
    assert f"scope {SERVER_SCOPE} is reserved" in exc.value.reason


@pytest.mark.parametrize("type_", ["builtin", "reference"])
async def test_create_rejects_unsupporting_auth_server(
    profile, supported, dummy_request, type_
):
    await _use_auth_server(profile, type_)
    with pytest.raises(web.HTTPBadRequest) as exc:
        await _authz_exchange(dummy_request, supported)
    assert "does not support the authorization_code grant" in exc.value.reason


# Offer


async def test_offer_has_issuer_state(authz_server, context, supported, dummy_request):
    record = await _authz_exchange(dummy_request, supported)
    offer = await _parse_cred_offer(context, record.exchange_id)

    assert list(offer["grants"]) == ["authorization_code"]
    issuer_state = offer["grants"]["authorization_code"]["issuer_state"]
    assert len(issuer_state) >= 43  # 32 random bytes, base64url
    # Only one authorization server is published, so the offer names none.
    assert "authorization_server" not in offer["grants"]["authorization_code"]
    assert offer["credential_configuration_ids"] == ["MyCred"]

    async with context.session() as session:
        stored = await OID4VCIExchangeRecord.retrieve_by_issuer_state(
            session, issuer_state
        )
    assert stored.exchange_id == record.exchange_id
    assert stored.state == OID4VCIExchangeRecord.STATE_OFFER_CREATED
    assert stored.code is None

    # Fetching the offer again returns the same issuer_state.
    again = await _parse_cred_offer(context, record.exchange_id)
    assert again["grants"]["authorization_code"]["issuer_state"] == issuer_state


async def test_offer_rejected_when_auth_server_changes(
    authz_server, profile, context, supported, dummy_request
):
    record = await _authz_exchange(dummy_request, supported)
    await _use_auth_server(profile, "builtin")
    with pytest.raises(web.HTTPBadRequest) as exc:
        await _parse_cred_offer(context, record.exchange_id)
    assert "does not support the authorization_code grant" in exc.value.reason


# Credential endpoint


def _token(issuer_state=None, refresh_id=None, **claims):
    payload = {"sub": "user-1", "scope": f"openid {SCOPE}", **IDENTITY, **claims}
    return AccessTokenResult(
        {},
        payload,
        True,
        exchange_key=refresh_id,
        issuer_state=issuer_state,
        scopes=AuthzCodeProvider().granted_scopes(None, payload),
    )


@pytest.fixture
def issuance(monkeypatch):
    """Accept any proof and issue a fixed credential; returns a token setter."""
    pop = MagicMock(verified=True, holder_kid="did:example:holder#0", holder_jwk=None)
    monkeypatch.setattr(
        credential_module, "handle_proof_of_posession", AsyncMock(return_value=pop)
    )
    processor = MagicMock()
    processor.issue = AsyncMock(return_value="credential")
    monkeypatch.setattr(
        CredProcessors, "issuer_for_format", MagicMock(return_value=processor)
    )

    def use_token(token):
        monkeypatch.setattr(
            credential_module, "check_token", AsyncMock(return_value=token)
        )

    return use_token


async def _offered(context, dummy_request, supported):
    record = await _authz_exchange(dummy_request, supported)
    offer = await _parse_cred_offer(context, record.exchange_id)
    return record, offer["grants"]["authorization_code"]["issuer_state"]


async def _request_credential(dummy_request):
    resp = await issue_cred(
        dummy_request(
            json_data={"credential_configuration_id": "MyCred", "proofs": {"jwt": ["x"]}}
        )
    )
    return resp.status, json.loads(resp.text)


async def _reload(context, record):
    async with context.session() as session:
        return await OID4VCIExchangeRecord.retrieve_by_id(session, record.exchange_id)


async def test_issues_and_binds_subject(
    authz_server, context, supported, dummy_request, issuance
):
    record, issuer_state = await _offered(context, dummy_request, supported)
    issuance(_token(issuer_state))

    status, body = await _request_credential(dummy_request)

    assert status == 200, body
    assert body["credentials"] == [{"format": "jwt_vc_json", "credential": "credential"}]
    stored = await _reload(context, record)
    assert stored.state == OID4VCIExchangeRecord.STATE_ISSUED
    assert stored.token_sub == "user-1"


@pytest.mark.parametrize(
    "claims",
    [
        {"email": "mallory@example.org"},  # someone else logged in
        {"email": None},
    ],
)
async def test_identity_mismatch_denied(
    authz_server, context, supported, dummy_request, issuance, claims
):
    record, issuer_state = await _offered(context, dummy_request, supported)
    issuance(_token(issuer_state, **claims))

    status, body = await _request_credential(dummy_request)

    assert (status, body["error"]) == (400, "credential_request_denied")
    assert (
        await _reload(context, record)
    ).state == OID4VCIExchangeRecord.STATE_OFFER_CREATED


async def test_missing_identity_claim_denied(
    authz_server, context, supported, dummy_request, issuance
):
    _, issuer_state = await _offered(context, dummy_request, supported)
    token = _token(issuer_state)
    del token.payload["email"]
    issuance(token)

    status, body = await _request_credential(dummy_request)
    assert (status, body["error"]) == (400, "credential_request_denied")


async def test_unknown_issuer_state_denied(
    authz_server, context, supported, dummy_request, issuance
):
    await _offered(context, dummy_request, supported)
    issuance(_token("not-an-issued-issuer-state"))

    status, body = await _request_credential(dummy_request)
    assert (status, body["error"]) == (400, "credential_request_denied")


async def test_missing_scope_is_insufficient_scope(
    authz_server, context, supported, dummy_request, issuance
):
    _, issuer_state = await _offered(context, dummy_request, supported)
    issuance(_token(issuer_state, scope="openid other_cred", cnf={"jkt": "thumb"}))

    with pytest.raises(web.HTTPForbidden) as exc:
        await _request_credential(dummy_request)
    assert json.loads(exc.value.text)["error"] == "insufficient_scope"
    assert exc.value.headers["WWW-Authenticate"] == 'DPoP error="insufficient_scope"'


async def test_refresh_id_token_cannot_reach_authorization_code_exchange(
    authz_server, context, supported, dummy_request, issuance
):
    record, _ = await _offered(context, dummy_request, supported)
    issuance(_token(refresh_id=record.refresh_id))

    status, body = await _request_credential(dummy_request)
    assert (status, body["error"]) == (400, "credential_request_denied")


async def test_issuer_state_token_cannot_reach_pre_authorized_exchange(
    authz_server, context, supported, dummy_request, issuance
):
    authz, issuer_state = await _offered(context, dummy_request, supported)
    # A pre-authorized exchange that (somehow) shares the refresh_id
    pre_auth = OID4VCIExchangeRecord(
        state=OID4VCIExchangeRecord.STATE_OFFER_CREATED,
        supported_cred_id=supported.supported_cred_id,
        credential_subject={},
        verification_method="did:example:issuer#key-1",
        issuer_id="did:example:issuer",
        refresh_id="shared",
    )
    authz = await _reload(context, authz)
    authz.refresh_id = "shared"
    authz.state = OID4VCIExchangeRecord.STATE_SUPERCEDED
    async with context.session() as session:
        await authz.save(session)
        await pre_auth.save(session)
    issuance(_token(issuer_state))

    status, body = await _request_credential(dummy_request)
    assert (status, body["error"]) == (400, "credential_request_denied")


async def test_replayed_issuer_state_after_issuance(
    authz_server, context, supported, dummy_request, issuance
):
    _, issuer_state = await _offered(context, dummy_request, supported)
    issuance(_token(issuer_state))
    assert (await _request_credential(dummy_request))[0] == 200

    status, body = await _request_credential(dummy_request)
    assert status == 400
    assert body["error"] == "invalid_nonce"  # already issued


async def test_another_holder_learns_nothing_about_an_issued_offer(
    authz_server, context, supported, dummy_request, issuance
):
    _, issuer_state = await _offered(context, dummy_request, supported)
    issuance(_token(issuer_state))
    assert (await _request_credential(dummy_request))[0] == 200

    # Someone else with the offer's issuer_state: denied, as for an open offer,
    # not told it was issued (invalid_nonce, as its holder is).
    issuance(_token(issuer_state, sub="user-2", email="mallory@example.org"))
    status, body = await _request_credential(dummy_request)
    assert (status, body["error"]) == (400, "credential_request_denied")


# Credential refresh


async def _refresh(dummy_request, record, supported, **extra):
    req = dummy_request(
        json_data=_body(supported, **extra), match_info={"refresh_id": record.refresh_id}
    )
    resp = await unwrap(credential_refresh)(req)  # past tenant_authentication
    return json.loads(resp.text)


async def test_refresh_keeps_grant_identity_and_subject(
    authz_server, context, supported, dummy_request, issuance
):
    record, issuer_state = await _offered(context, dummy_request, supported)
    issuance(_token(issuer_state))
    assert (await _request_credential(dummy_request))[0] == 200

    refreshed = await _refresh(dummy_request, record, supported)

    assert refreshed["refresh_id"] == record.refresh_id
    assert refreshed["grant"] == AUTHZ
    assert refreshed["expected_identity"] == IDENTITY
    assert refreshed["token_sub"] == "user-1"
    assert "issuer_state" not in refreshed

    # The refreshed token still carries the first issuer_state.
    status, body = await _request_credential(dummy_request)
    assert status == 200, body


async def test_refresh_denies_another_subject(
    authz_server, context, supported, dummy_request, issuance
):
    record, issuer_state = await _offered(context, dummy_request, supported)
    issuance(_token(issuer_state))
    assert (await _request_credential(dummy_request))[0] == 200
    await _refresh(dummy_request, record, supported)

    issuance(_token(issuer_state, sub="user-2"))
    status, body = await _request_credential(dummy_request)
    assert (status, body["error"]) == (400, "credential_request_denied")


async def test_refresh_cannot_change_grant(
    authz_server, context, supported, dummy_request, issuance
):
    record, issuer_state = await _offered(context, dummy_request, supported)
    issuance(_token(issuer_state))
    assert (await _request_credential(dummy_request))[0] == 200

    with pytest.raises(web.HTTPBadRequest) as exc:
        await _refresh(dummy_request, record, supported, grant=PRE_AUTH)
    assert "keeps the grant" in exc.value.reason


async def test_pre_authorized_refresh_unchanged(supported, dummy_request):
    record = await create_exchange(dummy_request(json_data=_body(supported)))
    refreshed = await _refresh(dummy_request, record, supported)
    assert refreshed["grant"] == PRE_AUTH
    assert "expected_identity" not in refreshed


# Required identity claims


async def _require_claims(profile, claims):
    async with profile.session() as session:
        try:
            config = await IssuerConfiguration.retrieve_by_id(
                session, get_wallet_id(profile)
            )
        except StorageNotFoundError:
            config = IssuerConfiguration(
                configuration_id=get_wallet_id(profile), new_with_id=True
            )
        config.required_identity_claims = claims
        await config.save(session)


async def test_create_requires_required_claim(
    authz_server, profile, supported, dummy_request
):
    await _require_claims(profile, {"national_id": None})
    with pytest.raises(web.HTTPBadRequest) as exc:
        await _authz_exchange(dummy_request, supported)
    assert "national_id" in exc.value.reason

    record = await _authz_exchange(
        dummy_request, supported, expected_identity={**IDENTITY, "national_id": "123"}
    )
    assert record.expected_identity == {**IDENTITY, "national_id": "123"}


async def test_create_adds_fixed_required_values(
    authz_server, profile, supported, dummy_request
):
    await _require_claims(profile, {"email": None, "email_verified": True})
    record = await _authz_exchange(dummy_request, supported)
    assert record.expected_identity == {**IDENTITY, "email_verified": True}


async def test_create_rejects_contradicting_fixed_value(
    authz_server, profile, supported, dummy_request
):
    await _require_claims(profile, {"email_verified": True})
    with pytest.raises(web.HTTPBadRequest) as exc:
        await _authz_exchange(
            dummy_request,
            supported,
            expected_identity={**IDENTITY, "email_verified": False},
        )
    assert "email_verified=true" in exc.value.reason


async def test_plugin_required_claims_apply(
    authz_server, profile, supported, dummy_request, monkeypatch
):
    monkeypatch.setenv("OID4VCI_REQUIRED_IDENTITY_CLAIMS", '{"email_verified": true}')
    # The tenant cannot loosen the plugin's fixed value.
    await _require_claims(profile, {"email_verified": None})
    record = await _authz_exchange(dummy_request, supported)
    assert record.expected_identity == {**IDENTITY, "email_verified": True}


async def test_pre_authorized_ignores_required_claims(profile, supported, dummy_request):
    await _require_claims(profile, {"national_id": None})
    record = await create_exchange(dummy_request(json_data=_body(supported)))
    assert record.grant == PRE_AUTH
    assert record.expected_identity is None


async def test_credential_checks_fixed_value(
    authz_server, profile, context, supported, dummy_request, issuance
):
    await _require_claims(profile, {"email_verified": True})
    _, issuer_state = await _offered(context, dummy_request, supported)

    issuance(_token(issuer_state, email_verified=False))
    status, body = await _request_credential(dummy_request)
    assert (status, body["error"]) == (400, "credential_request_denied")

    issuance(_token(issuer_state, email_verified=True))
    status, body = await _request_credential(dummy_request)
    assert status == 200, body


async def test_credential_denied_when_requirement_added_after_offer(
    authz_server, profile, context, supported, dummy_request, issuance
):
    record, issuer_state = await _offered(context, dummy_request, supported)
    await _require_claims(profile, {"national_id": None})
    issuance(_token(issuer_state, national_id="123"))

    status, body = await _request_credential(dummy_request)

    assert (status, body["error"]) == (400, "credential_request_denied")
    assert (
        await _reload(context, record)
    ).state == OID4VCIExchangeRecord.STATE_OFFER_CREATED


async def test_refresh_needs_new_required_claim(
    authz_server, profile, context, supported, dummy_request, issuance
):
    record, issuer_state = await _offered(context, dummy_request, supported)
    issuance(_token(issuer_state))
    assert (await _request_credential(dummy_request))[0] == 200
    await _require_claims(profile, {"national_id": None})

    with pytest.raises(web.HTTPBadRequest) as exc:
        await _refresh(dummy_request, record, supported)
    assert "national_id" in exc.value.reason

    identity = {**IDENTITY, "national_id": "123"}
    refreshed = await _refresh(
        dummy_request, record, supported, expected_identity=identity
    )
    assert refreshed["expected_identity"] == identity
    issuance(_token(issuer_state, national_id="123"))
    status, body = await _request_credential(dummy_request)
    assert status == 200, body


async def _put_issuer_configuration(dummy_request, body):
    resp = await unwrap(put_issuer_configuration)(dummy_request(json_data=body))
    return json.loads(resp.text)


async def test_issuer_configuration_stores_required_claims(profile, dummy_request):
    claims = {"email": None, "email_verified": True}
    stored = await _put_issuer_configuration(
        dummy_request, {"required_identity_claims": claims}
    )
    assert stored["required_identity_claims"] == claims

    async with profile.session() as session:
        config = await IssuerConfiguration.retrieve_by_id(session, get_wallet_id(profile))
    assert config.required_identity_claims == claims
    # A policy, not issuer metadata.
    assert "required_identity_claims" not in config.issuer_metadata("https://i.example")


@pytest.mark.parametrize("claims", [["email"], {"": None}])
async def test_issuer_configuration_rejects_malformed_required_claims(
    dummy_request, claims
):
    with pytest.raises(web.HTTPBadRequest) as exc:
        await _put_issuer_configuration(
            dummy_request, {"required_identity_claims": claims}
        )
    assert "required_identity_claims" in exc.value.reason


# Credential configuration scope


async def _create_jwt_config(dummy_request, **body):
    from jwt_vc_json.routes import supported_credential_create_jwt  # noqa: PLC0415

    resp = await unwrap(supported_credential_create_jwt)(
        dummy_request(json_data={"format": "jwt_vc_json", **body})
    )
    return json.loads(resp.text)


async def test_config_scope_set_on_create(supported, dummy_request):
    created = await _create_jwt_config(
        dummy_request,
        id="MyCredES384",
        scope=SCOPE,  # same type as `supported`: may share its scope
        credential_definition={"type": ["VerifiableCredential", "MyCred"]},
    )
    assert created["scope"] == SCOPE


async def test_config_scope_of_another_type_rejected(supported, dummy_request):
    with pytest.raises(web.HTTPBadRequest) as exc:
        await _create_jwt_config(
            dummy_request,
            id="Other",
            scope=SCOPE,
            credential_definition={"type": ["VerifiableCredential", "Other"]},
        )
    assert "already used by MyCred" in exc.value.reason


async def test_config_scope_cannot_be_reserved(dummy_request):
    with pytest.raises(web.HTTPBadRequest) as exc:
        await _create_jwt_config(
            dummy_request,
            id="Other",
            scope="email",
            credential_definition={"type": ["VerifiableCredential", "Other"]},
        )
    assert "reserved" in exc.value.reason


async def test_config_scope_reserved_by_the_tenants_server(authz_server, dummy_request):
    with pytest.raises(web.HTTPBadRequest) as exc:
        await _create_jwt_config(
            dummy_request,
            id="Other",
            scope=SERVER_SCOPE,
            credential_definition={"type": ["VerifiableCredential", "Other"]},
        )
    assert "reserved" in exc.value.reason


@pytest.mark.parametrize("scope", [SERVER_SCOPE, "basic"])
async def test_config_scope_only_reserved_by_its_own_server(dummy_request, scope):
    # The built-in authorization server reserves no scopes of its own, and the
    # core reserves no other server's (e.g. Keycloak's "basic").
    created = await _create_jwt_config(
        dummy_request,
        id="Other",
        scope=scope,
        credential_definition={"type": ["VerifiableCredential", "Other"]},
    )
    assert created["scope"] == scope


async def test_config_scope_must_be_one_value(dummy_request):
    with pytest.raises(web.HTTPBadRequest) as exc:
        await _create_jwt_config(
            dummy_request,
            id="Other",
            scope="two scopes",
            credential_definition={"type": ["VerifiableCredential", "Other"]},
        )
    assert "scope" in exc.value.reason
