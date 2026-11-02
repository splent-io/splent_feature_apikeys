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


def _flag(value: str) -> bool:
    return str(value).strip().lower() in ("1", "true", "yes", "on")


def _days(value: str) -> list[int]:
    """A comma separated list of whole numbers of days."""
    return [int(item) for item in _list(value)]


def inject_config(app):
    app.config.update(
        {
            # Life given to a token when the caller does not ask for one.
            "APIKEYS_DEFAULT_TTL_DAYS": int(
                os.getenv("APIKEYS_DEFAULT_TTL_DAYS", "90")
            ),
            # The longest life a token may be given, whoever asks.
            "APIKEYS_MAX_TTL_DAYS": int(os.getenv("APIKEYS_MAX_TTL_DAYS", "365")),
            # Whether a token may be issued that never expires. Off, every
            # token has an expiry, on the form and on the API alike.
            "APIKEYS_ALLOW_NO_EXPIRY": _flag(
                os.getenv("APIKEYS_ALLOW_NO_EXPIRY", "false")
            ),
            # Days before the expiry the owner is mailed, once per threshold,
            # by the notify-expiring command.
            "APIKEYS_EXPIRY_NOTICE_DAYS": _days(
                os.getenv("APIKEYS_EXPIRY_NOTICE_DAYS", "30,7")
            ),
            # The sign-in provider an account must have linked to create a
            # new token, such as orcid. Empty, any account may.
            "APIKEYS_REQUIRED_IDENTITY": os.getenv("APIKEYS_REQUIRED_IDENTITY", ""),
            # Tokens one account may hold that are neither revoked nor
            # expired. 0 turns the cap off.
            "APIKEYS_MAX_ACTIVE_TOKENS": int(
                os.getenv("APIKEYS_MAX_ACTIVE_TOKENS", "50")
            ),
            # Days a revoked or expired token is kept, so its holder is told
            # why it stopped working, before the purge command removes it.
            "APIKEYS_PURGE_AFTER_DAYS": int(
                os.getenv("APIKEYS_PURGE_AFTER_DAYS", "90")
            ),
            # What happening to an account revokes its tokens.
            "APIKEYS_REVOKE_ON": _list(
                os.getenv("APIKEYS_REVOKE_ON", "password_changed,account_disabled")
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
            # Calls a client without a token may make each minute, from one
            # address, to the routes that answer one (an API's published
            # data). 0 asks every caller for a token.
            "APIKEYS_PUBLIC_READS_PER_MINUTE": int(
                os.getenv("APIKEYS_PUBLIC_READS_PER_MINUTE", "60")
            ),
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
