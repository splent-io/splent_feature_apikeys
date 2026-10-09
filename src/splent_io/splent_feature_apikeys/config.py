"""
apikeys feature configuration.

Injects environment variables into Flask app.config.
Every value has a working default, so the feature needs no .env entry to run.

To regenerate from source code: splent feature:inject-config splent_feature_apikeys
"""

import os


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
        }
    )
