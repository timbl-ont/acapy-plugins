"""Credential issuance endpoints for OID4VCI."""

import logging
from typing import Any, Dict, List, Optional
from urllib.parse import quote
import json

from acapy_agent.admin.request_context import AdminRequestContext
from acapy_agent.core.error import BaseError
from acapy_agent.messaging.models.base import BaseModelError
from acapy_agent.messaging.models.openapi import OpenAPISchema
from acapy_agent.storage.error import StorageError, StorageNotFoundError
from aiohttp import web
from aiohttp_apispec import (
    docs,
    querystring_schema,
    request_schema,
    response_schema,
)
from marshmallow import fields

from ..auth_providers import AccessTokenResult
from ..config import Config
from ..cred_processor import BatchIssuance, CredProcessorError, CredProcessors
from ..dpop import DPOP_HEADER
from ..identity_claims import required_identity_claims, unmet_identity_claims
from ..key_attestation import (
    KeyAttestationError,
    KeyAttestationResult,
    verify_key_attestation,
)
from ..models.exchange import OID4VCIExchangeRecord
from ..oauth_errors import oauth_error
from ..models.supported_cred import SupportedCredential
from ..pop_result import PopResult
from ..routes import CredOfferQuerySchema, CredOfferResponseSchemaVal
from ..routes.helpers import _parse_cred_offer
from ..utils import public_request_url
from .token import check_nonce, check_token, handle_proof_of_posession

LOGGER = logging.getLogger(__name__)


@docs(tags=["oid4vci"], summary="Dereference a credential offer.")
@querystring_schema(CredOfferQuerySchema())
@response_schema(CredOfferResponseSchemaVal(), 200)
async def dereference_cred_offer(request: web.BaseRequest):
    """Dereference a credential offer.

    Reference URI is acquired from the /oid4vci/credential-offer-by-ref endpoint
    (see routes.get_cred_offer_by_ref()).
    """
    context: AdminRequestContext = request["context"]
    exchange_id = request.query["exchange_id"]

    offer = await _parse_cred_offer(context, exchange_id)
    return web.json_response(
        {
            "offer": offer,
            "credential_offer": f"openid-credential-offer://?credential_offer={quote(json.dumps(offer))}",
        }
    )


def _request_denied() -> web.HTTPException:
    """OID4VCI 1.0 §8.3.1.2 credential_request_denied, revealing nothing more."""
    return oauth_error(400, "credential_request_denied", "Credential request denied.")


_MISSING = object()


def _check_authorization_code_identity(
    token_result: AccessTokenResult,
    ex_record: OID4VCIExchangeRecord,
    required: Dict[str, Any],
) -> str:
    """Check who an authorization code token is for; return its sub.

    - The token must name the exchange by issuer_state, and the exchange must
      use the authorization code grant (neither grant reaches the other's
      exchanges).
    - The exchange's expected_identity must meet the issuer's required
      identity claims as they are now (an offer made before they changed may
      not).
    - Every expected_identity claim must match, so only the person the
      exchange was created for gets the credential.
    - The token's sub must match the sub of the first issuance, if any.

    Every failure is the same credential_request_denied.
    """
    payload = token_result.payload
    if not token_result.issuer_state or not ex_record.is_authorization_code:
        LOGGER.info(
            "Credential request denied: token and exchange %s use different grants",
            ex_record.exchange_id,
        )
        raise _request_denied()

    expected = ex_record.expected_identity or {}
    unmet = unmet_identity_claims(expected, required)
    if unmet:
        LOGGER.info(
            "Credential request denied: exchange %s does not bind the required "
            "identity claims %s",
            ex_record.exchange_id,
            ", ".join(unmet),
        )
        raise _request_denied()
    if not expected or any(
        payload.get(claim, _MISSING) != value for claim, value in expected.items()
    ):
        LOGGER.info(
            "Credential request denied: identity does not match exchange %s",
            ex_record.exchange_id,
        )
        raise _request_denied()

    sub = payload.get("sub")
    if not isinstance(sub, str) or not sub or ex_record.token_sub not in (None, sub):
        LOGGER.info(
            "Credential request denied: token subject does not match exchange %s",
            ex_record.exchange_id,
        )
        raise _request_denied()
    return sub


def _check_token_scope(
    token_result: AccessTokenResult, supported: SupportedCredential
) -> None:
    """The configuration's scope must be one the token grants (RFC 6750 §3.1)."""
    if supported.scope and supported.scope in token_result.scopes:
        return
    cnf = token_result.payload.get("cnf")
    bound = isinstance(cnf, dict) and cnf.get("jkt")
    raise oauth_error(
        403,
        "insufficient_scope",
        f"The token's scope does not include {supported.scope}.",
        www_authenticate="DPoP" if bound else "Bearer",
    )


async def _open_exchange(
    context, token_result: AccessTokenResult
) -> tuple[OID4VCIExchangeRecord, SupportedCredential, Optional[str]]:
    """Find the open exchange a token authorizes, and check the token against it.

    An authorization code token names its exchange by the offer's
    issuer_state, whose refresh_id still finds the open exchange after a
    credential refresh. For the authorization code grant, who the token is for
    is checked before any answer that depends on the exchange's state (issued,
    replaced, open), so only its holder learns it; then the token's scope.

    Returns the exchange, its credential configuration and, for the
    authorization code grant, the token's sub.
    """
    origin = None
    refresh_id = token_result.exchange_key
    token_sub = None
    try:
        async with context.profile.session() as session:
            if token_result.issuer_state:
                origin = await OID4VCIExchangeRecord.retrieve_by_issuer_state(
                    session, token_result.issuer_state
                )
                if origin is None:
                    LOGGER.info("Credential request denied: unknown issuer_state")
                    raise _request_denied()
                refresh_id = origin.refresh_id
            try:
                ex_record = await OID4VCIExchangeRecord.retrieve_by_refresh_id(
                    session, refresh_id=refresh_id
                )
            except StorageNotFoundError:
                ex_record = None

            authorization_code = origin is not None or (
                ex_record is not None and ex_record.is_authorization_code
            )
            if authorization_code:
                bound = (
                    ex_record
                    or await OID4VCIExchangeRecord.latest_by_refresh_id(
                        session, refresh_id
                    )
                    or origin
                )
                required = await required_identity_claims(session, context.profile)
                token_sub = _check_authorization_code_identity(
                    token_result, bound, required
                )

            if ex_record is None:
                # OID4VCI 1.0 §7.5: a request after the credential was issued
                # replays its nonce.
                issued = {
                    "refresh_id": refresh_id,
                    "state": OID4VCIExchangeRecord.STATE_ISSUED,
                }
                if refresh_id and await OID4VCIExchangeRecord.query(session, issued):
                    raise oauth_error(
                        400,
                        "invalid_nonce",
                        "Nonce already used; credential was already issued.",
                    )
                raise oauth_error(
                    400, "invalid_credential_request", "No credential offer available."
                )
            supported = await SupportedCredential.retrieve_by_id(
                session, ex_record.supported_cred_id
            )
    except StorageNotFoundError as err:
        raise oauth_error(
            400, "invalid_credential_request", "No credential offer available."
        ) from err
    except (StorageError, BaseModelError) as err:
        raise oauth_error(400, "invalid_credential_request", err.roll_up) from err

    if authorization_code:
        _check_token_scope(token_result, supported)
    return ex_record, supported, token_sub


def types_are_subset(request: Optional[List[str]], supported: Optional[List[str]]):
    """Compare types."""
    if request is None:
        return False
    if supported is None:
        return False
    return set(request).issubset(set(supported))


async def _verify_attestation(
    profile, proof_metadata, attestation: str, c_nonce: str | None
) -> KeyAttestationResult:
    """Verify one F.3 attestation and redeem its nonce once for all keys."""
    if not isinstance(proof_metadata, dict):
        raise oauth_error(
            400, "invalid_proof", "attestation proof type is not configured"
        )
    try:
        result = await verify_key_attestation(profile, attestation, proof_metadata)
    except KeyAttestationError as err:
        raise oauth_error(400, err.error, err.description) from err
    # Redeemed only after the attestation verifies, so a forged attestation
    # cannot consume a wallet's nonce.
    await check_nonce(profile, result.nonce, c_nonce)
    LOGGER.info(
        "Key attestation verified: iss=%s kid=%s attested_key_count=%s "
        "key_storage=%s user_authentication=%s",
        result.iss,
        result.kid,
        len(result.attested_keys),
        result.key_storage,
        result.user_authentication,
    )
    return result


class IssueCredentialRequestSchema(OpenAPISchema):
    """Request schema for the /credential endpoint (OID4VCI 1.0).

    Per OID4VCI 1.0 § 7.2: credential_identifier and format are mutually exclusive.
    Either credential_identifier (1.0) OR format (draft) must be provided.
    """

    credential_identifier = fields.Str(
        required=False,
        metadata={
            "description": "OID4VCI 1.0: Identifier of the credential configuration.",
            "example": "UniversityDegreeCredential",
        },
    )
    format = fields.Str(
        required=False,
        metadata={
            "description": "Draft spec: Credential format.",
            "example": "jwt_vc_json",
        },
    )
    type = fields.List(
        fields.Str(),
        metadata={"description": "Credential types (optional)."},
    )
    proof = fields.Dict(
        required=False, metadata={"description": "Proof of possession (key binding)."}
    )
    proofs = fields.Dict(
        required=False,
        metadata={"description": "One jwt proof or one attestation JWT attesting keys."},
    )


@docs(tags=["oid4vc"], summary="Issue a credential")
@request_schema(IssueCredentialRequestSchema())
async def issue_cred(request: web.Request):
    """The Credential Endpoint issues a Credential (OID4VCI 1.0).

    As validated upon presentation of a valid Access Token.
    Supports both credential_identifier (OID4VCI 1.0) and format (draft spec).
    """
    context: AdminRequestContext = request["context"]
    # check_token raises HTTPUnauthorized on auth failures — propagate as-is.
    token_result = await check_token(
        context,
        request.headers.get("Authorization"),
        dpop_proof=request.headers.get(DPOP_HEADER),
        htu=public_request_url(Config.from_settings(context.settings), request),
        published_endpoint="credential_endpoint",
    )
    req_body = await request.json()
    proofs = req_body.get("proofs")
    LOGGER.info(
        "Credential request: configuration=%s format=%s proof_types=%s",
        req_body.get("credential_configuration_id")
        or req_body.get("credential_identifier"),
        req_body.get("format"),
        list(proofs) if isinstance(proofs, dict) else list(req_body.keys() & {"proof"}),
    )

    try:
        return await _issue_cred_inner(context, token_result, req_body)
    except web.HTTPException as exc:
        if exc.status in (401, 403):
            raise  # propagate auth errors unchanged
        # ACA-Py's ready_middleware intercepts web.HTTPBadRequest and re-raises
        # it as HTTPBadRequest(reason=str(e)), stripping our JSON body and
        # setting wrong Content-Type.  By catching here and returning a Response
        # directly we bypass the middleware.
        err_body: dict = {}
        if exc.text:
            try:
                err_body = json.loads(exc.text)
            except (json.JSONDecodeError, ValueError):
                err_body = {
                    "error": "invalid_credential_request",
                    "error_description": exc.reason,
                }
        else:
            err_body = {
                "error": "invalid_credential_request",
                "error_description": exc.reason or "Bad Request",
            }
        LOGGER.info(
            "Credential request rejected: error=%s reason=%s",
            err_body.get("error"),
            err_body.get("error_description"),
        )
        return web.json_response(err_body, status=exc.status)


async def _issue_cred_inner(context, token_result, req_body):
    """Inner implementation of issue_cred; all errors raised as HTTPException."""
    # OID4VCI 1.0 § 7.2: credential_identifier and format are mutually exclusive.
    # Also accept credential_configuration_id (OID4VCI 1.0 final spec field name).
    # Track which field was used in the request to return the correct error code.
    raw_credential_identifier = req_body.get("credential_identifier")
    raw_credential_config_id = req_body.get("credential_configuration_id")
    credential_identifier = raw_credential_identifier or raw_credential_config_id
    format_field = req_body.get("format")

    if credential_identifier and format_field:
        raise oauth_error(
            400,
            "invalid_credential_request",
            "credential_identifier and format are mutually exclusive",
        )

    if not credential_identifier and not format_field:
        raise oauth_error(
            400,
            "invalid_credential_request",
            "credential_identifier or format is required",
        )

    ex_record, supported, token_sub = await _open_exchange(context, token_result)

    if not supported.format:
        raise oauth_error(
            400, "invalid_credential_request", "SupportedCredential missing format."
        )

    # Handle both OID4VCI 1.0 (credential_identifier/credential_configuration_id)
    # and draft spec (format). Error codes per OID4VCI 1.0 §8.3.1.2.
    if credential_identifier:
        # OID4VCI 1.0: Match by credential_identifier or credential_configuration_id.
        if supported.identifier != credential_identifier:
            # Distinguish request type for correct error code.
            if raw_credential_identifier:
                raise oauth_error(
                    400,
                    "unknown_credential_identifier",
                    "credential_identifier does not match offer",
                )
            else:
                raise oauth_error(
                    400,
                    "unknown_credential_configuration",
                    "credential_configuration_id is not supported",
                )
    else:
        # Draft spec: Match by format
        if supported.format != format_field:
            raise oauth_error(
                400,
                "invalid_credential_request",
                "Requested format does not match offer.",
            )

    authorization_details = token_result.payload.get("authorization_details", None)
    if authorization_details:
        found = any(
            isinstance(ad, dict)
            and ad.get("credential_configuration_id") == supported.identifier
            for ad in authorization_details
        )
        if not found:
            raise oauth_error(
                400,
                "invalid_credential_request",
                f"{supported.identifier} is not authorized by the token.",
            )

    # When enable_nonce_endpoint=False, c_nonce is needed for PoP validation.
    # Sources (in priority order):
    #   1. token introspect payload (external auth server)
    #   2. exchange record (local token endpoint stores it at issuance time)
    c_nonce = token_result.payload.get("c_nonce") or ex_record.nonce

    # Normalize proof: accept both 'proof' (singular, draft spec) and
    # 'proofs' (OID4VCI 1.0 final spec: exactly one proof type, §8.2)
    proof_types_supported = supported.proof_types_supported or {}
    holders: list[PopResult] = []
    proof_type = "jwt"
    proofs = req_body.get("proofs")
    if isinstance(proofs, dict):
        # Ignore a "proof_type" member, as the previous proofs.jwt lookup did
        proofs = {k: v for k, v in proofs.items() if k != "proof_type"}
    if "proof" in req_body:
        proof = req_body["proof"]
        # The singular form only carries jwt proofs; apply the same listing rule
        # as `proofs` so it cannot bypass an attestation-only configuration.
        if (
            not isinstance(proof, dict)
            or proof.get("proof_type", "jwt") != "jwt"
            or not isinstance(proof.get("jwt"), str)
            or (proof_types_supported and "jwt" not in proof_types_supported)
        ):
            raise oauth_error(
                400,
                "invalid_proof",
                f"proof is not a supported jwt proof for {supported.identifier}",
            )
        holders = [await handle_proof_of_posession(context.profile, proof, c_nonce)]
    elif isinstance(proofs, dict) and proofs:
        if len(proofs) > 1:
            raise oauth_error(
                400,
                "invalid_credential_request",
                "proofs must contain exactly one proof type",
            )
        proof_type, proof_values = next(iter(proofs.items()))
        if proof_type not in ("jwt", "attestation") or (
            proof_types_supported and proof_type not in proof_types_supported
        ):
            raise oauth_error(
                400,
                "invalid_proof",
                f"proof type {proof_type} is not supported for {supported.identifier}",
            )
        if not isinstance(proof_values, list) or len(proof_values) != 1:
            raise oauth_error(
                400,
                "invalid_proof",
                f"proofs.{proof_type} must contain exactly one proof",
            )
        if proof_type == "attestation":
            attestation = await _verify_attestation(
                context.profile,
                proof_types_supported.get("attestation"),
                proof_values[0],
                c_nonce,
            )
            holders = [
                PopResult({}, {}, verified=True, holder_kid=None, holder_jwk=dict(key))
                for key in attestation.attested_keys
            ]
        else:
            holders = [
                await handle_proof_of_posession(
                    context.profile,
                    {"proof_type": "jwt", "jwt": proof_values[0]},
                    c_nonce,
                )
            ]
    else:
        raise oauth_error(
            400, "invalid_proof", f"proof is required for {supported.format}"
        )

    if not all(holder.verified for holder in holders):
        raise oauth_error(400, "invalid_proof", "Proof signature verification failed.")

    try:
        processors = context.inject(CredProcessors)
        processor = processors.issuer_for_format(supported.format)
    except CredProcessorError as e:
        raise oauth_error(400, "invalid_credential_request", e.message) from e

    credentials = []
    last_error = None
    # Single-key calls omit `batch`, so processors without batch support still work
    batch_kwargs = {"batch": BatchIssuance()} if len(holders) > 1 else {}
    for index, holder in enumerate(holders):
        try:
            credential = await processor.issue(
                req_body, supported, ex_record, holder, context, **batch_kwargs
            )
        except (BaseError, ValueError) as e:
            if not isinstance(e, CredProcessorError) and len(holders) == 1:
                raise
            reason = e.message if isinstance(e, CredProcessorError) else str(e)
            LOGGER.info(
                "Credential instance failed: format=%s proof_type=%s "
                "instance=%s reason=%s",
                supported.format,
                proof_type,
                index,
                reason,
            )
            last_error = reason
            continue
        credentials.append({"format": supported.format, "credential": credential})
        LOGGER.info(
            "Credential issued: format=%s proof_type=%s instance=%s",
            supported.format,
            proof_type,
            index,
        )

    if not credentials:
        if batch_kwargs:
            async with context.session() as session:
                ex_record.state = OID4VCIExchangeRecord.STATE_FAILED
                await ex_record.save(session, reason="No batch credentials issued")
        raise oauth_error(
            400,
            "invalid_credential_request",
            last_error or "No credentials issued",
        )

    async with context.session() as session:
        ex_record.state = OID4VCIExchangeRecord.STATE_ISSUED
        if token_sub:
            # Bind the exchange (and its refreshes) to the person who logged in.
            ex_record.token_sub = token_sub
        # Cause webhook to be emitted
        await ex_record.save(session, reason="Credential issued")

    # OID4VCI 1.0 §7.3.1: response MUST contain `credentials` (array) or `transaction_id`.
    # Only return the 'credentials' array (OID4VCI 1.0), not the legacy 'credential' key.
    cred_response = {"credentials": credentials}
    if ex_record.notification_id:
        cred_response["notification_id"] = ex_record.notification_id

    return web.json_response(cred_response)
