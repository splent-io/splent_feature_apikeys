"""
apikeys feature configuration.

Injects environment variables into Flask app.config.
Every value has a working default, so the feature needs no .env entry to run.

[tool.splent.config_schema] in pyproject.toml declares each one's type and
range. A framework that reads it (1.22.0 and later) resolves them itself
right after inject_config, so a value of the wrong type stops the start
there, as int() below does, and a value out of range does too. An older one
leaves them to this module.

To regenerate from source code: splent feature:inject-config splent_feature_apikeys
"""

import os


def _list(value: str) -> list[str]:
    """A comma separated variable, as product:env writes a TOML list."""
    return [item.strip() for item in (value or "").split(",") if item.strip()]


def inject_config(app):
    app.config.update(
        {
            # Life given to a token when the caller does not ask for one.
            "APIKEYS_DEFAULT_TTL_DAYS": int(
                os.getenv("APIKEYS_DEFAULT_TTL_DAYS", "90")
            ),
            # Failed credential attempts allowed per caller and window.
            "APIKEYS_MAX_LOGIN_ATTEMPTS": int(
                os.getenv("APIKEYS_MAX_LOGIN_ATTEMPTS", "5")
            ),
            "APIKEYS_LOGIN_WINDOW_SECONDS": int(
                os.getenv("APIKEYS_LOGIN_WINDOW_SECONDS", "300")
            ),
            # Failed attempts allowed against ONE account from every address
            # put together, for the distributed case a per address budget
            # cannot see. Higher than the per address one on purpose, so the
            # single attacker is caught by their own budget first.
            "APIKEYS_MAX_ACCOUNT_ATTEMPTS": int(
                os.getenv("APIKEYS_MAX_ACCOUNT_ATTEMPTS", "20")
            ),
            # Failed attempts allowed from ONE address against every account
            # together, for the sprayer a per account budget never sees. Far
            # above an office or campus NAT's honest mistakes.
            "APIKEYS_MAX_ADDRESS_ATTEMPTS": int(
                os.getenv("APIKEYS_MAX_ADDRESS_ATTEMPTS", "200")
            ),
            # Hard ceiling on how many throttle buckets one worker holds while
            # it counts on its own, before auth's shared table exists. That
            # store is the only thing an unauthenticated caller can make this
            # process allocate, so it is bounded rather than trusted.
            "APIKEYS_THROTTLE_MAX_KEYS": int(
                os.getenv("APIKEYS_THROTTLE_MAX_KEYS", "10000")
            ),
            # Largest body POST /api/v1/auth/tokens will read, in bytes. It
            # carries an e-mail, a password and a label.
            "APIKEYS_MAX_BODY_BYTES": int(os.getenv("APIKEYS_MAX_BODY_BYTES", "8192")),
            # The registered scopes this product hands out. Empty offers
            # every scope the installed features registered.
            "APIKEYS_SCOPES": _list(os.getenv("APIKEYS_SCOPES", "")),
            # What a caller that does not choose is granted, and what the
            # token form ticks. Empty grants every offered scope that was
            # registered as a default.
            "APIKEYS_DEFAULT_SCOPES": _list(os.getenv("APIKEYS_DEFAULT_SCOPES", "")),
            # Headers besides Authorization: Bearer that carry the raw token,
            # for API clients written against another convention.
            "APIKEYS_HEADER_ALIASES": _list(os.getenv("APIKEYS_HEADER_ALIASES", "")),
        }
    )
