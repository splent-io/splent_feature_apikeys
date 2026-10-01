"""The CLI's login and logout reach the API without a CSRF token.

Both endpoints are called by ``splent login`` and ``splent logout``, never by
a browser form, and neither rides on the session cookie. With the framework's
CSRF protection applied to them, both answered 400.
"""

from types import SimpleNamespace

from splent_io.splent_feature_apikeys import _exempt_token_api_from_csrf


class _RecordingCsrf:
    def __init__(self):
        self.exempted = []

    def exempt(self, view):
        self.exempted.append(view.__name__)
        return view


def test_only_the_machine_api_is_exempt():
    csrf = _RecordingCsrf()
    _exempt_token_api_from_csrf(SimpleNamespace(extensions={"splent_csrf": csrf}))
    assert sorted(csrf.exempted) == ["api_create_token", "api_revoke_current_token"]


def test_nothing_happens_when_csrf_is_off():
    _exempt_token_api_from_csrf(SimpleNamespace(extensions={}))
