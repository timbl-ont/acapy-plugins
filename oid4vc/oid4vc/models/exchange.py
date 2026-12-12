"""Exchange record for OID4VCI."""

from datetime import datetime
from typing import Any, Dict, Optional, Union

from acapy_agent.core.profile import ProfileSession
from acapy_agent.messaging.models.base_record import (
    BaseExchangeRecord,
    BaseRecordSchema,
)
from acapy_agent.messaging.util import datetime_to_str
from acapy_agent.messaging.valid import (
    ISO8601_DATETIME_EXAMPLE,
    ISO8601_DATETIME_VALIDATE,
    Uri,
)
from marshmallow import fields
from marshmallow.validate import OneOf
from uuid_utils import uuid4


class OID4VCIExchangeRecord(BaseExchangeRecord):
    """OID4VCI Exchange Record."""

    class Meta:
        """OID4VCI Exchange Record metadata."""

        schema_class = "OID4VCIExchangeRecordSchema"

    RECORD_TYPE = "oid4vci"
    # EVENT_NAMESPACE = "oid4vci"
    RECORD_TOPIC = "oid4vci"
    RECORD_ID_NAME = "exchange_id"
    STATE_CREATED = "created"
    STATE_OFFER_CREATED = "offer"
    STATE_ISSUED = "issued"
    STATE_FAILED = "failed"
    STATE_ACCEPTED = "accepted"
    STATE_DELETED = "deleted"
    STATE_SUPERCEDED = "superceded"
    STATES = (
        STATE_CREATED,
        STATE_OFFER_CREATED,
        STATE_ISSUED,
        STATE_FAILED,
        STATE_ACCEPTED,
        STATE_DELETED,
        STATE_SUPERCEDED,
    )
    TAG_NAMES = {
        "state",
        "supported_cred_id",
        "refresh_id",
        "notification_id",
        "code",
        "issuer_state",
    }
    # Credential Offer grant (OID4VCI 1.0 §4.1.1)
    GRANT_PRE_AUTHORIZED_CODE = "pre-authorized_code"
    GRANT_AUTHORIZATION_CODE = "authorization_code"
    GRANTS = (GRANT_PRE_AUTHORIZED_CODE, GRANT_AUTHORIZATION_CODE)

    def __init__(
        self,
        *,
        exchange_id: Optional[str] = None,
        state: str,
        supported_cred_id: str,
        credential_subject: Dict[str, Any],
        verification_method: str,
        issuer_id: str,
        refresh_id: Optional[str] = None,
        notification_id: Optional[str] = None,
        notification_event: Optional[dict] = None,
        nonce: Optional[str] = None,
        pin: Optional[str] = None,
        code: Optional[str] = None,
        token: Optional[str] = None,
        expires_at: Union[str, datetime, None] = None,
        pin_attempts: Optional[int] = None,
        code_redeemed_at: Optional[str] = None,
        grant: Optional[str] = None,
        issuer_state: Optional[str] = None,
        expected_identity: Optional[Dict[str, Any]] = None,
        token_sub: Optional[str] = None,
        **kwargs,
    ):
        """Initialize a new OID4VCIExchangeRecord."""
        super().__init__(exchange_id, state or "init", **kwargs)
        self.supported_cred_id = supported_cred_id
        self.credential_subject = credential_subject  # (received from submit)
        self.verification_method = verification_method
        self.issuer_id = issuer_id
        self.refresh_id = refresh_id or str(uuid4())
        self.notification_id = notification_id
        self.notification_event = notification_event
        self.nonce = nonce  # in offer
        self.pin = pin  # (when relevant)
        self.code = code
        self.token = token
        self.expires_at = datetime_to_str(expires_at)
        # Failed tx_code attempts for the current pre-authorized code.
        self.pin_attempts = pin_attempts or 0
        # Set when the current pre-authorized code is redeemed (single use).
        self.code_redeemed_at = code_redeemed_at
        # Grant in the Credential Offer; unset means pre-authorized code.
        self.grant = grant or self.GRANT_PRE_AUTHORIZED_CODE
        # authorization_code grant: the offer's issuer_state, which comes back
        # as an access token claim and identifies this exchange.
        self.issuer_state = issuer_state
        # authorization_code grant: access token claims (name -> value) that
        # must all match before a credential is issued.
        self.expected_identity = expected_identity
        # authorization_code grant: the access token `sub` of the first
        # issuance; later issuances for this refresh_id must carry the same.
        self.token_sub = token_sub

    @property
    def exchange_id(self) -> str:
        """Accessor for the ID associated with this exchange record."""
        return self._id

    @property
    def record_value(self) -> dict:
        """Return dict representation of the exchange record for storage."""
        return {
            prop: getattr(self, prop)
            for prop in (
                "supported_cred_id",
                "credential_subject",
                "verification_method",
                "issuer_id",
                "refresh_id",
                "notification_id",
                "notification_event",
                "nonce",
                "pin",
                "code",
                "token",
                "expires_at",
                "pin_attempts",
                "code_redeemed_at",
                "grant",
                "issuer_state",
                "expected_identity",
                "token_sub",
            )
        }

    @property
    def is_authorization_code(self) -> bool:
        """Whether the offer uses the authorization code grant."""
        return self.grant == self.GRANT_AUTHORIZATION_CODE

    @classmethod
    async def retrieve_by_refresh_id(
        cls,
        session: ProfileSession,
        refresh_id: str | None,
        for_update: bool = False,
    ):
        """Retrieve an exchange record by refresh_id."""
        tag_filter: dict[str, Any] = {
            "refresh_id": refresh_id,
            "$or": [
                {"state": OID4VCIExchangeRecord.STATE_CREATED},
                {"state": OID4VCIExchangeRecord.STATE_OFFER_CREATED},
            ],
        }
        if refresh_id:
            return await cls.retrieve_by_tag_filter(
                session, tag_filter=tag_filter, for_update=for_update
            )
        return None

    @classmethod
    async def retrieve_by_issuer_state(
        cls, session: ProfileSession, issuer_state: str | None
    ) -> Optional["OID4VCIExchangeRecord"]:
        """Retrieve the exchange whose offer carried this issuer_state, if any.

        Any state: after a credential refresh the exchange is superseded, but
        it still names the refresh_id that leads to the active exchange.
        """
        if not issuer_state or not isinstance(issuer_state, str):
            return None
        records = await cls.query(session, {"issuer_state": issuer_state})
        return records[0] if len(records) == 1 else None

    @classmethod
    async def latest_by_refresh_id(
        cls, session: ProfileSession, refresh_id: str
    ) -> Optional["OID4VCIExchangeRecord"]:
        """Return the most recent exchange for a refresh_id, in any state."""
        records = await cls.query(session, {"refresh_id": refresh_id})
        if not records:
            return None
        return max(records, key=lambda record: record.created_at or "")

    @classmethod
    async def retrieve_by_notification_id(
        cls, session: ProfileSession, notification_id: str | None
    ):
        """Retrieve an exchange record by notification_id."""
        if notification_id:
            return await cls.retrieve_by_tag_filter(
                session, {"notification_id": notification_id}
            )
        return None

    @classmethod
    async def retrieve_by_code(
        cls, session: ProfileSession, code: str, for_update: bool = False
    ):
        """Retrieve an exchange record by code."""
        return await cls.retrieve_by_tag_filter(
            session, {"code": code}, for_update=for_update
        )


class OID4VCIExchangeRecordSchema(BaseRecordSchema):
    """OID4VCI Exchange Record Schema."""

    class Meta:
        """OID4VCI Exchange Record Schema metadata."""

        model_class = OID4VCIExchangeRecord

    exchange_id = fields.Str(
        required=False,
        description="Exchange identifier",
    )
    supported_cred_id = fields.Str(
        required=True,
        metadata={
            "description": "Identifier used to identify credential supported record",
        },
    )
    credential_subject = fields.Dict(
        required=True,
        metadata={
            "description": "desired claim and value in credential",
        },
    )
    verification_method = fields.Str(
        required=True,
        validate=Uri(),
        metadata={
            "description": "Information used to identify the issuer keys",
            "example": (
                "did:key:z6Mkgg342Ycpuk263R9d8Aq6MUaxPn1DDeHyGo38EefXmgDL#z6Mkgg34"
                "2Ycpuk263R9d8Aq6MUaxPn1DDeHyGo38EefXmgDL"
            ),
        },
    )
    issuer_id = fields.Str(
        required=True,
        validate=Uri(),
        metadata={
            "description": "Information used to identify the issuer",
            "example": ("did:key:z6Mkgg342Ycpuk263R9d8Aq6MUaxPn1DDeHyGo38EefXmgDL"),
        },
    )
    refresh_id = fields.Str(
        required=False,
    )
    notification_id = fields.Str(
        required=False,
    )
    notification_event = fields.Dict(
        required=False,
    )
    nonce = fields.Str(
        required=False,
    )
    pin = fields.Str(
        required=False,
    )
    token = fields.Str(
        required=False,
    )
    code = fields.Str(
        required=False,
    )
    pin_attempts = fields.Int(
        required=False,
        metadata={"description": "Failed tx_code attempts for the current code"},
    )
    code_redeemed_at = fields.Str(
        required=False,
        metadata={"description": "When the current pre-authorized code was redeemed"},
    )
    grant = fields.Str(
        required=False,
        validate=OneOf(OID4VCIExchangeRecord.GRANTS),
        metadata={
            "description": "Grant in the Credential Offer",
            "example": OID4VCIExchangeRecord.GRANT_PRE_AUTHORIZED_CODE,
        },
    )
    issuer_state = fields.Str(
        required=False,
        metadata={"description": "issuer_state of the authorization_code offer"},
    )
    expected_identity = fields.Dict(
        keys=fields.Str(),
        required=False,
        metadata={
            "description": (
                "authorization_code grant: access token claims that must all "
                "match before a credential is issued"
            ),
            "example": {"email": "alice@example.org"},
        },
    )
    token_sub = fields.Str(
        required=False,
        metadata={
            "description": (
                "authorization_code grant: access token sub the exchange is "
                "bound to after the first issuance"
            )
        },
    )
    expires_at = fields.Str(
        required=False,
        validate=ISO8601_DATETIME_VALIDATE,
        metadata={
            "description": "Expiration time",
            "example": ISO8601_DATETIME_EXAMPLE,
        },
    )
