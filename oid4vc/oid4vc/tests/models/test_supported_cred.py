import pytest
from acapy_agent.core.profile import Profile

from marshmallow import ValidationError

from oid4vc.models.supported_cred import (
    SCOPE_VALIDATE,
    SupportedCredential,
    check_scope,
)


@pytest.fixture
def record():
    yield SupportedCredential(
        format="jwt_vc_json",
        identifier="MyCredential",
        credential_signing_alg_values_supported=["EdDSA"],
        proof_types_supported={"jwt": {"proof_signing_alg_values_supported": ["ES256"]}},
        format_data={
            "credentialSubject": {"name": "alice"},
            "type": ["VerifiableCredential", "UniversityDegreeCredential"],
        },
    )


def test_serde(record: SupportedCredential):
    record._id = "123"
    serialized = record.serialize()
    deserialized = SupportedCredential.deserialize(serialized)
    assert record == deserialized


@pytest.mark.asyncio
async def test_save(profile: Profile, record: SupportedCredential):
    async with profile.session() as session:
        await record.save(session)
        if record.supported_cred_id is None:
            pytest.fail("No supported_cred_id after save")
        loaded = await SupportedCredential.retrieve_by_id(
            session, record.supported_cred_id
        )
        assert loaded == record


def test_metadata(record: SupportedCredential):
    assert record.metadata() == {
        "format": "jwt_vc_json",
        "credential_signing_alg_values_supported": ["EdDSA"],
        "proof_types_supported": {
            "jwt": {"proof_signing_alg_values_supported": ["ES256"]}
        },
        "credential_metadata": {
            "credentialSubject": {"name": "alice"},
            "type": ["VerifiableCredential", "UniversityDegreeCredential"],
        },
    }


def test_metadata_parses_numeric_string_alg_values():
    record = SupportedCredential(
        format="jwt_vc_json",
        identifier="MyCredential",
        credential_signing_alg_values_supported=["-7", "EdDSA"],
    )

    metadata = record.metadata()

    assert metadata["credential_signing_alg_values_supported"] == [-7, "EdDSA"]


@pytest.mark.parametrize(
    "kwargs, expected",
    [
        (
            {"format_data": {"doctype": "org.iso.18013.5.1.mDL"}},
            ("doctype", "org.iso.18013.5.1.mDL"),
        ),
        (
            {"format_data": {"vct": "https://example.com/id"}},
            ("vct", "https://example.com/id"),
        ),
        (
            {"vc_additional_data": {"vct": "https://example.com/id"}},
            ("vct", "https://example.com/id"),
        ),
        (
            {"vc_additional_data": {"type": ["MyCred", "VerifiableCredential"]}},
            ("type", ("MyCred", "VerifiableCredential")),
        ),
        ({}, ("identifier", "cred-1")),
    ],
)
def test_credential_type(kwargs, expected):
    assert (
        SupportedCredential(identifier="cred-1", **kwargs).credential_type() == expected
    )


async def test_scope_conflict(profile: Profile):
    """A scope maps to one credential type; configurations of a type may share it."""
    sd_jwt = SupportedCredential(
        identifier="IdCard",
        format="vc+sd-jwt",
        scope="id_card",
        format_data={"vct": "https://example.com/id"},
    )
    async with profile.session() as session:
        await sd_jwt.save(session)

        same_type = SupportedCredential(
            identifier="IdCardES384",
            format="vc+sd-jwt",
            scope="id_card",
            format_data={"vct": "https://example.com/id"},
        )
        assert await same_type.scope_conflict(session) is None

        other_type = SupportedCredential(
            identifier="mDL",
            format="mso_mdoc",
            scope="id_card",
            format_data={"doctype": "org.iso.18013.5.1.mDL"},
        )
        conflict = await other_type.scope_conflict(session)
        assert conflict.identifier == "IdCard"

        # A record is not in conflict with itself when updated.
        sd_jwt.format_data = {"vct": "https://example.com/id-v2"}
        assert await sd_jwt.scope_conflict(session) is None

        unscoped = SupportedCredential(identifier="NoScope", format="vc+sd-jwt")
        assert await unscoped.scope_conflict(session) is None


@pytest.mark.parametrize("scope", ["id_card", "urn:example:id", "a.b-c~d"])
def test_scope_validate_accepts(scope):
    SCOPE_VALIDATE(scope)


@pytest.mark.parametrize("scope", ["two scopes", "", 'quote"', "back\\slash"])
def test_scope_validate_rejects(scope):
    with pytest.raises(ValidationError):
        SCOPE_VALIDATE(scope)


@pytest.mark.parametrize("scope", ["openid", "email", "offline_access"])
def test_scope_validate_rejects_reserved(scope):
    with pytest.raises(ValidationError, match="reserved"):
        SCOPE_VALIDATE(scope)


def test_scope_validate_leaves_server_scopes_to_the_provider():
    # e.g. Keycloak's "basic": reserved by its provider, not by the core
    SCOPE_VALIDATE("basic")


async def test_check_scope_rejects_the_servers_reserved_scopes(profile):
    record = SupportedCredential(identifier="Id", format="vc+sd-jwt", scope="basic")
    async with profile.session() as session:
        await check_scope(session, record)
        with pytest.raises(ValueError, match="reserved"):
            await check_scope(session, record, frozenset({"basic"}))
