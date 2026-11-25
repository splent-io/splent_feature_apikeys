"""What a token can be granted, declared by the features that check it.

A scope belongs to the feature whose routes ask for it: the feature that
guards ``@require_token("read_reports")`` is the one that knows what
``read_reports`` lets a token do, and how to say so to the person creating
the token. So each such feature declares its scopes here from its own
``init_feature``, with a label, and this feature never has to learn the
domain of the product it is installed in::

    from flask_babel import lazy_gettext as _l
    from splent_io.splent_feature_apikeys.scopes import register_api_scope

    def init_feature(app):
        register_api_scope("read_reports", _l("Read the published reports"))

A scope that lets a token change things registers with ``default=False``.
It is offered like any other, but a caller only gets it by asking for it::

    register_api_scope("write_reports", _l("Publish reports"), default=False)

Such a scope also counts as one that writes (``writes``, which follows
``default`` unless said), and only an account that may act sensitively
(auth's ``User.may_act_sensitively``: one carried over from an older site
confirms its address first) is granted one. A scope that writes and is
still a default says so::

    register_api_scope("write_spl", _l("Publish"), writes=True)

What a product offers is then decided at request time, from two settings:

- ``APIKEYS_SCOPES`` narrows the registered scopes to the ones the product
  wants to hand out. Empty means every registered scope.
- ``APIKEYS_DEFAULT_SCOPES`` is what a caller that does not choose gets, and
  what the form ticks. Empty means every offered scope that was registered
  as a default, so never one registered with ``default=False``. A product
  can still name such a scope here, and then it is a default.

Both are read on every call, never cached at import, so the token form, the
JSON endpoint and :meth:`ApiTokenService.mint` always agree with the
configuration of the app that is answering.

The registry only governs what can be GRANTED. A token keeps the scopes it
was minted with, and ``require_token`` checks those, so narrowing the offer
later never breaks a token that is already in use.

A scope can also be an ALIAS: the name an older API gave what its feature
now splits into finer scopes. It stands for them, in three places::

    register_api_scope("datasets:read", _l("Read datasets and their files"))
    register_api_scope(
        "read_dataset", _l("Read datasets (version 2)"), alias_of=["datasets:read"]
    )

- A token that carries the alias has every scope it stands for, so a key
  issued under the old name keeps working on the routes that ask for the
  new ones.
- A caller that asks for the alias is granted what it stands for, never the
  alias itself, so a client written against the old names still gets a
  token.
- A product that names the alias in APIKEYS_SCOPES or APIKEYS_DEFAULT_SCOPES
  names what it stands for, so its settings keep meaning what they meant.

An alias is never offered on the form, and writes when one of the scopes it
stands for does.

NOTE: like the framework's registries, _scopes is populated once at app
startup (init_feature) and read-only during request handling. Registering
the same name again replaces its label, order and default, which is the
refinement semantics used everywhere, and keeps it from appearing twice when
a second app is created in the same process (tests, reload).
"""

from __future__ import annotations

import itertools
import logging
from typing import NamedTuple

from flask import current_app

logger = logging.getLogger(__name__)


class ApiScope(NamedTuple):
    name: str
    label: object
    order: int
    seq: int
    default: bool = True
    writes: bool = False
    # What an alias stands for; empty for a scope that is no alias.
    stands_for: tuple[str, ...] = ()


_scopes: dict[str, ApiScope] = {}
_sequence = itertools.count()
# Misconfigurations already logged. The settings are read on every request,
# and one warning per mistake is enough to find it.
_warned: set[tuple[str, tuple[str, ...]]] = set()


def register_api_scope(
    name: str,
    label=None,
    order: int = 100,
    *,
    default: bool = True,
    writes: bool | None = None,
    alias_of=None,
) -> None:
    """Declare a scope a token can be granted, or an alias of others.

    Args:
        name: what ``require_token`` asks for and what the token stores, for
            example ``"read_reports"``. Tokens keep their scopes comma
            separated, so a name cannot contain a comma or blank space.
        label: what the scope lets a token do, shown beside its checkbox on
            the token form. Pass a lazy string (``lazy_gettext``) so it is
            translated for each reader rather than once at startup. Without
            one the form shows the name alone.
        order: lower is listed first (default 100). Equal orders keep the
            order of registration.
        default: whether a caller that does not choose gets it while the
            product leaves APIKEYS_DEFAULT_SCOPES empty (default True). Pass
            False for a scope that lets a token change things, so a token
            only gets it when someone asks for it.
        writes: whether it lets a token change things (write, publish), so
            only an account whose address is confirmed is granted it. None,
            the default, takes it from ``default``: a scope that is not a
            default writes.
        alias_of: the scopes an alias stands for (see the module doc), by
            name. They need not be registered yet. An alias writes when one
            of them does, whatever ``default`` and ``writes`` say.

    Raises:
        ValueError: when a name is empty or would break the stored list, or
            an alias stands for itself or for nothing.
    """
    name = _checked_name(name)
    stands_for = ()
    if alias_of is not None:
        if isinstance(alias_of, str):
            alias_of = [alias_of]
        stands_for = tuple(dict.fromkeys(_checked_name(item) for item in alias_of))
        if not stands_for or name in stands_for:
            raise ValueError(
                f"The alias {name!r} has to stand for one scope at least, "
                "other than itself"
            )
    known = _scopes.get(name)
    seq = known.seq if known is not None else next(_sequence)
    writes = not default if writes is None else bool(writes)
    _scopes[name] = ApiScope(name, label, order, seq, bool(default), writes, stands_for)


def _checked_name(name) -> str:
    name = str(name or "")
    if (
        not name
        or name != name.strip()
        or "," in name
        or any(char.isspace() for char in name)
    ):
        raise ValueError(
            f"An API scope name must be one word with no comma, got {name!r}"
        )
    return name


def is_alias(name: str) -> bool:
    """Whether ``name`` was registered as an alias of other scopes."""
    scope = _scopes.get(name)
    return scope is not None and bool(scope.stands_for)


def expand_scopes(names) -> list[str]:
    """``names``, each alias among them followed by what it stands for, in
    the order given and once each. What a token that carries ``names`` may
    do, and what a caller that asks for them asks for."""
    expanded: list[str] = []

    def add(name: str) -> None:
        if name in expanded:
            return
        expanded.append(name)
        scope = _scopes.get(name)
        for target in scope.stands_for if scope is not None else ():
            add(target)

    for name in names or ():
        add(str(name))
    return expanded


def granted(scopes, required: str) -> bool:
    """Whether a token that carries ``scopes`` has ``required``: among them,
    or stood for by an alias among them."""
    return required in expand_scopes(scopes)


def registered_scopes() -> list[str]:
    """Every scope any feature declared, its aliases too, in listing order."""
    return [
        scope.name for scope in sorted(_scopes.values(), key=lambda s: (s.order, s.seq))
    ]


def scope_writes(name: str) -> bool:
    """Whether the scope lets a token change things. A name no feature
    registered is taken to write, so nothing unknown slips through, and an
    alias writes when one of the scopes it stands for does."""
    scope = _scopes.get(name)
    if scope is None:
        return True
    if scope.stands_for:
        return any(
            scope_writes(target)
            for target in expand_scopes(scope.stands_for)
            if not is_alias(target)
        )
    return scope.writes


def writing_scopes(scopes) -> list[str]:
    """The ones of ``scopes`` that write, in the order given."""
    return [name for name in scopes or () if scope_writes(name)]


def scope_label(name: str):
    """The label a scope was registered with, or its name when it has none."""
    scope = _scopes.get(name)
    if scope is None or scope.label is None:
        return name
    return scope.label


def _warn_once(setting: str, names: list[str], problem: str) -> None:
    key = (setting, tuple(names))
    if key not in _warned:
        _warned.add(key)
        logger.warning("%s names %s: %s", setting, problem, ", ".join(names))


def _setting(key: str) -> list[str]:
    """A list setting, whether config.py split it already or a product put a
    comma separated string straight into app.config."""
    value = current_app.config.get(key) or []
    if isinstance(value, str):
        value = value.split(",")
    return [str(item).strip() for item in value if str(item).strip()]


def offered_scopes() -> list[str]:
    """The scopes this product hands out, in listing order.

    Every registered scope that is no alias, narrowed to APIKEYS_SCOPES
    when the product sets it, where an alias names what it stands for. A
    name in that setting that no feature registered is ignored, and said so
    in the log, since it usually means a feature is missing from the
    product.
    """
    registered = [name for name in registered_scopes() if not is_alias(name)]
    wanted = _setting("APIKEYS_SCOPES")
    if not wanted:
        return registered
    unknown = [name for name in wanted if name not in _scopes]
    if unknown:
        _warn_once("APIKEYS_SCOPES", unknown, "scopes no installed feature registers")
    wanted = expand_scopes(wanted)
    return [name for name in registered if name in wanted]


def default_scopes() -> list[str]:
    """What a caller that does not choose is granted, in listing order.

    The offered scopes that were registered as a default, or the offered
    scopes APIKEYS_DEFAULT_SCOPES names when the product sets it (an alias
    naming what it stands for), whatever they were registered with. A
    default that is not offered is never granted: the setting can only
    narrow the offer, not widen it.
    """
    offered = offered_scopes()
    wanted = _setting("APIKEYS_DEFAULT_SCOPES")
    if not wanted:
        return [name for name in offered if _scopes[name].default]
    wanted = expand_scopes(wanted)
    stray = [name for name in wanted if name not in offered and not is_alias(name)]
    if stray:
        _warn_once(
            "APIKEYS_DEFAULT_SCOPES", stray, "scopes this product does not offer"
        )
    return [name for name in offered if name in wanted]


def scope_choices() -> list[tuple[str, object]]:
    """``(name, label)`` for every offered scope, the token form's choices."""
    return [(name, scope_label(name)) for name in offered_scopes()]


def clean_scopes(scopes) -> list[str]:
    """Keep the offered scopes, in listing order, without repeats.

    Anything else a caller asks for is dropped, so a token can never be
    granted a scope the product does not hand out. An alias asks for what it
    stands for.
    """
    requested = set(expand_scopes(scopes))
    return [scope for scope in offered_scopes() if scope in requested]


def clear_api_scopes() -> None:
    """Drop every registered scope. Intended for use in test teardown."""
    _scopes.clear()
