"""Throttle for failed credential attempts on the token endpoint.

POST /api/v1/auth/tokens is the only endpoint of this feature that accepts a
password, so it is the one worth slowing down. Successful calls are never
counted, only failures, and a success clears both buckets.

ONE COUNT FOR THE WHOLE PRODUCT. The counters used to live in each process.
Behind seventeen gunicorn workers a guesser's attempts were spread across
seventeen budgets, and forty failures met two refusals in the production
rehearsal. They are now counted by auth's shared throttle
(``splent_io.splent_feature_auth.throttle``), in a table of the product's
database that every worker of every container sees. auth is already a
dependency of this feature, and its module explains how the count stays
correct under concurrent workers, why only digests are stored, how expired
rows go without a cron, and how a product that has not run auth's migration
yet falls back to counting in the process instead of failing.

This feature keeps its own budget (APIKEYS_MAX_LOGIN_ATTEMPTS,
APIKEYS_MAX_ACCOUNT_ATTEMPTS, APIKEYS_LOGIN_WINDOW_SECONDS) and its own
buckets, apart from the login form's.

ONE ACCOUNT, HOWEVER IT IS SPELLED. Both buckets count against
``account_identity``, the account the database resolves the typed address
to, so the spellings its collation equates with the account's address
(accents, full width, case) share one budget instead of each bringing a
fresh one.

NEVER A LOCKOUT. A bucket only ever refuses a caller who has not proved the
password. See ``routes.api_create_token``: the address bucket is consulted
before the password check because that is the work worth avoiding, and the
account bucket only after it, so somebody who types their own password
correctly is let in no matter how much noise a stranger has made against their
address.
"""

from __future__ import annotations

from splent_io.splent_feature_auth.throttle import (
    DEFAULT_MAX_KEYS,
    SharedThrottle,
    SlidingWindowThrottle,
    account_identity,
    bucket_key,
)

__all__ = [
    "DEFAULT_MAX_KEYS",
    "PUBLIC_WINDOW_SECONDS",
    "CredentialThrottle",
    "SharedThrottle",
    "SlidingWindowThrottle",
    "account_identity",
    "account_throttle",
    "bucket_key",
    "configure_from_app",
    "credential_throttle",
    "public_throttle",
    "source_throttle",
]

#: Kept under its old name so nothing that imported it has to change. It is
#: the per process counter, which the shared throttle falls back to.
CredentialThrottle = SlidingWindowThrottle

#: Failures from one source address against one account. Checked BEFORE the
#: password is verified, because verifying one is the expensive work and this
#: is a budget the caller spends on themselves.
credential_throttle = SharedThrottle("apikeys.address", max_attempts=5)

#: Failures against one account from anywhere at all. Its ceiling is higher on
#: purpose: it aggregates every address in the world, so it must not fire
#: before the per address budget that is meant to catch a single attacker
#: first. It exists for the distributed case, where a pool of addresses gives
#: five free guesses each and no account level ceiling at all.
#:
#: It is checked only AFTER the credentials have been read and only when they
#: were wrong, which is what keeps it from becoming a lockout: whoever knows
#: the password is let in however much noise a stranger has made.
account_throttle = SharedThrottle("apikeys.account", max_attempts=20)

#: Failures from one source address against every account together, for the
#: sprayer who tries one or two passwords on many accounts and so never fills
#: either budget above. Checked BEFORE the password, like the per address one,
#: and never cleared by a success, so a sprayer cannot reset it with an
#: account of their own. It refuses everyone behind that address once spent,
#: so it sits far above a NAT's honest traffic, as auth's does.
source_throttle = SharedThrottle("apikeys.source", max_attempts=200)

#: The calls a client without a token makes from one address to the routes
#: that answer one (``require_token(..., public=True)``: the published data
#: of an API). Every such call counts, not only a failed one, so it is the
#: same machinery spent per call; APIKEYS_PUBLIC_READS_PER_MINUTE is its
#: budget, over a minute. A caller with a token is never counted here.
PUBLIC_WINDOW_SECONDS = 60
public_throttle = SharedThrottle(
    "apikeys.public", max_attempts=60, window_seconds=PUBLIC_WINDOW_SECONDS
)


def configure_from_app(app) -> None:
    window = app.config.get("APIKEYS_LOGIN_WINDOW_SECONDS", 300)
    # Caps only the per process fallback. The shared table has no such limit
    # to need, since its rows expire and are removed as new ones arrive.
    max_keys = app.config.get("APIKEYS_THROTTLE_MAX_KEYS", DEFAULT_MAX_KEYS)

    credential_throttle.max_attempts = app.config.get("APIKEYS_MAX_LOGIN_ATTEMPTS", 5)
    credential_throttle.window_seconds = window
    credential_throttle.max_keys = max_keys

    account_throttle.max_attempts = app.config.get("APIKEYS_MAX_ACCOUNT_ATTEMPTS", 20)
    account_throttle.window_seconds = window
    account_throttle.max_keys = max_keys

    source_throttle.max_attempts = app.config.get("APIKEYS_MAX_ADDRESS_ATTEMPTS", 200)
    source_throttle.window_seconds = window
    source_throttle.max_keys = max_keys

    public_throttle.max_attempts = app.config.get("APIKEYS_PUBLIC_READS_PER_MINUTE", 60)
    public_throttle.window_seconds = PUBLIC_WINDOW_SECONDS
    public_throttle.max_keys = max_keys
