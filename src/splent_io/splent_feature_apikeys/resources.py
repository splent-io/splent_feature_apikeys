"""What a token can be limited to, declared by the features that check it.

A scope says what a token may do; a restriction says to what. A token
limited to two datasets publishes those two and nothing else, whatever its
scopes, so a script that versions one model can hold a token that cannot
touch the rest of its owner's work (AP-4).

As with scopes, the feature whose routes act on a kind of resource is the
one that knows it, so it declares the kind from its own ``init_feature``,
with a label and the choices an account has::

    from flask_babel import lazy_gettext as _l
    from splent_io.splent_feature_apikeys.resources import register_api_resource

    def init_feature(app):
        register_api_resource(
            "dataset",
            _l("Datasets"),
            choices=lambda user: [(d.id, d.title) for d in datasets_of(user)],
        )

``choices(user)`` answers ``(id, label)`` for every resource of the kind
``user`` may limit a token to: what the token form lists, and what a token
asked for on the JSON endpoint may name. An id is a whole number.

The feature then asks, on each request, whether the token reaches the
resource it is about to act on::

    from splent_io.splent_feature_apikeys.resources import token_allows

    if not token_allows(g.api_token, "dataset", dataset.id):
        ...

A token with no restriction of that kind reaches every resource its owner
does, which is what every token did before restrictions existed. A request
without a token (a public read) is not limited by any.

Like the scope registry, _kinds is filled once at startup and read-only
while serving; registering a kind again replaces it.
"""

from __future__ import annotations

import itertools
import logging
from typing import Callable, NamedTuple

logger = logging.getLogger(__name__)


class ApiResourceKind(NamedTuple):
    kind: str
    label: object
    choices: Callable
    order: int
    seq: int


_kinds: dict[str, ApiResourceKind] = {}
_sequence = itertools.count()

#: The longest kind name, the width of ApiTokenResource.kind.
MAX_KIND_LENGTH = 32


def register_api_resource(kind: str, label=None, *, choices, order: int = 100):
    """Declare a kind of resource a token can be limited to.

    Args:
        kind: what the token stores and ``token_allows`` is asked about,
            ``"dataset"``. One word in small letters.
        label: what the token form calls them. Pass a lazy string.
        choices: ``choices(user)`` → ``[(id, label), ...]``, the resources
            of the kind ``user`` may limit a token to.
        order: lower is listed first on the form.

    Raises:
        ValueError: for a kind that is not one short word.
    """
    kind = str(kind or "")
    if (
        not kind
        or len(kind) > MAX_KIND_LENGTH
        or not kind.replace("_", "").isalnum()
        or kind != kind.lower()
    ):
        raise ValueError(
            f"A resource kind is one word in small letters, of at most "
            f"{MAX_KIND_LENGTH} characters, got {kind!r}"
        )
    known = _kinds.get(kind)
    seq = known.seq if known is not None else next(_sequence)
    _kinds[kind] = ApiResourceKind(kind, label, choices, order, seq)


def registered_resources() -> list[ApiResourceKind]:
    """Every kind declared, in listing order."""
    return sorted(_kinds.values(), key=lambda k: (k.order, k.seq))


def resource_label(kind: str):
    found = _kinds.get(kind)
    if found is None or found.label is None:
        return kind
    return found.label


def choices_for(user, kind: str) -> list[tuple[int, object]]:
    """What ``user`` may limit a token to, of ``kind``. A feature whose
    choices fail is logged, and offers nothing."""
    found = _kinds.get(kind)
    if found is None or user is None:
        return []
    try:
        return [(int(value), label) for value, label in found.choices(user) or ()]
    except Exception:
        logger.exception("apikeys: the %s a token may be limited to failed", kind)
        return []


def form_value(kind: str, resource_id) -> str:
    """How the token form names one resource: ``kind:id``."""
    return f"{kind}:{int(resource_id)}"


def form_choices(user) -> list[tuple[str, object, object]]:
    """``(value, label, kind label)`` of everything ``user`` may limit a
    token to, kind by kind: the token form's choices."""
    return [
        (form_value(kind.kind, value), label, resource_label(kind.kind))
        for kind in registered_resources()
        for value, label in choices_for(user, kind.kind)
    ]


def clean_resources(user, requested) -> dict[str, list[int]]:
    """The restriction a caller asks for, checked: ``{kind: [id, ...]}``.

    ``requested`` is a mapping of kinds to ids (the JSON endpoint) or a
    list of ``kind:id`` values (the form), and None or empty for none. Each
    kind must be registered and each id among ``user``'s choices of it, so
    a token is never limited to something its owner cannot reach. Raises
    ValueError, with a message for the developer who asked, otherwise.
    """
    if not requested:
        return {}
    if isinstance(requested, dict):
        pairs = []
        for kind, ids in requested.items():
            if ids is None:
                continue
            if not isinstance(ids, (list, tuple)):
                raise ValueError(f"The {kind} a token is limited to are a list of ids")
            pairs.extend((str(kind), value) for value in ids)
    elif isinstance(requested, (list, tuple)):
        pairs = [tuple(str(item).partition(":")[::2]) for item in requested]
    else:
        raise ValueError("What a token is limited to is an object of lists of ids")

    cleaned: dict[str, list[int]] = {}
    allowed: dict[str, set[int]] = {}
    for kind, value in pairs:
        if kind not in _kinds:
            raise ValueError(f"A token cannot be limited to {kind!r} here")
        if isinstance(value, bool):
            raise ValueError(f"{value!r} is not the id of one of your {kind}")
        try:
            resource_id = int(str(value).strip())
        except ValueError:
            raise ValueError(f"{value!r} is not the id of one of your {kind}") from None
        if kind not in allowed:
            allowed[kind] = {value for value, _label in choices_for(user, kind)}
        if resource_id not in allowed[kind]:
            raise ValueError(f"{resource_id} is not one of your {kind}")
        if resource_id not in cleaned.setdefault(kind, []):
            cleaned[kind].append(resource_id)
    return cleaned


def token_restriction(api_token, kind: str) -> frozenset[int] | None:
    """The ids of ``kind`` ``api_token`` is limited to, or None when it is
    not limited to any (and for no token at all, a public read)."""
    if api_token is None:
        return None
    return api_token.restriction(kind)


def token_allows(api_token, kind: str, *resource_ids) -> bool:
    """Whether ``api_token`` reaches the resource ``resource_ids`` name: it
    is limited to none of ``kind``, or to one of them. A resource may go by
    several ids (a dataset version, and the first version of its lineage),
    any of which counts."""
    restriction = token_restriction(api_token, kind)
    if restriction is None:
        return True
    return any(
        resource_id is not None and int(resource_id) in restriction
        for resource_id in resource_ids
    )


def restriction_payload(api_token) -> dict[str, list[int]]:
    """What a token is limited to, kind by kind, as the JSON API says it."""
    payload: dict[str, list[int]] = {}
    for row in api_token.resources:
        payload.setdefault(row.kind, []).append(row.resource_id)
    return payload


def clear_api_resources() -> None:
    """Drop every registered kind. Intended for use in test teardown."""
    _kinds.clear()
