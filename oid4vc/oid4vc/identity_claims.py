"""Required identity claims for authorization code offers.

An issuer can require that every authorization code exchange binds to certain
access token claims (``expected_identity``). The requirement is a map of claim
name to value: ``None`` means the controller supplies the value for each
exchange; any other value is fixed for every exchange. It is set for the whole
plugin (``oid4vci.required_identity_claims``) and per tenant
(``IssuerConfiguration.required_identity_claims``). A tenant can add claims or
fix a value the plugin leaves open, but cannot drop or change one the plugin
requires.
"""

import json
from typing import Any, Dict, List, Optional

from acapy_agent.core.profile import Profile, ProfileSession

from .config import Config
from .utils import get_issuer_configuration


def merge_required_identity_claims(
    plugin: Optional[Dict[str, Any]], tenant: Optional[Dict[str, Any]]
) -> Dict[str, Any]:
    """Combine the plugin's and the tenant's requirements.

    Every claim of either is required. A value the plugin fixes wins; where the
    plugin leaves a value open, the tenant may fix it.
    """
    merged = dict(tenant or {})
    for claim, value in (plugin or {}).items():
        if value is not None or claim not in merged:
            merged[claim] = value
    return merged


async def required_identity_claims(
    session: ProfileSession, profile: Profile
) -> Dict[str, Any]:
    """Return the identity claims the current tenant's exchanges must bind to."""
    plugin = Config.from_settings(profile.settings).required_identity_claims
    issuer_config = await get_issuer_configuration(session, profile)
    tenant = issuer_config.required_identity_claims if issuer_config else None
    return merge_required_identity_claims(plugin, tenant)


def unmet_identity_claims(
    expected_identity: Optional[Dict[str, Any]], required: Dict[str, Any]
) -> List[str]:
    """Describe each requirement the expected identity does not meet."""
    expected = expected_identity or {}
    unmet = []
    for claim, value in required.items():
        if expected.get(claim) is None:
            unmet.append(claim if value is None else f"{claim}={json.dumps(value)}")
        elif value is not None and expected[claim] != value:
            unmet.append(f"{claim}={json.dumps(value)}")
    return unmet


def with_required_identity_claims(
    expected_identity: Dict[str, Any], required: Dict[str, Any]
) -> Dict[str, Any]:
    """Add the required fixed values to an expected identity, and check it.

    Raises ValueError naming what is missing or contradicts the requirement.
    """
    merged = dict(expected_identity)
    for claim, value in required.items():
        if value is not None and claim not in merged:
            merged[claim] = value
    unmet = unmet_identity_claims(merged, required)
    if unmet:
        raise ValueError(
            "expected_identity must include the identity claims this issuer "
            f"requires: {', '.join(unmet)}"
        )
    return merged
