from flask_babel import lazy_gettext as _l
from flask_wtf import FlaskForm
from wtforms import IntegerField, SelectMultipleField, StringField, SubmitField
from wtforms.validators import DataRequired, Length, NumberRange, Optional
from wtforms.widgets import CheckboxInput, ListWidget

from splent_io.splent_feature_apikeys.services import (
    AVAILABLE_SCOPES,
    DEFAULT_SCOPES,
    MAX_TTL_DAYS,
)


#: What each scope lets a token do, as the form offers it. A scope with no
#: entry here is shown by its name alone.
SCOPE_LABELS = {
    "read_spl": _l("Read product lines from the command line"),
    "write_spl": _l("Publish product lines and their releases"),
}


class ApiTokenForm(FlaskForm):
    """The create-a-token form on /developer/tokens/new."""

    name = StringField(
        _l("Name"),
        validators=[DataRequired(), Length(max=128)],
        description=_l("Something that tells you later what this token is for"),
    )
    scopes = SelectMultipleField(
        _l("Scopes"),
        choices=[(scope, SCOPE_LABELS.get(scope, scope)) for scope in AVAILABLE_SCOPES],
        default=list(DEFAULT_SCOPES),
        option_widget=CheckboxInput(),
        widget=ListWidget(prefix_label=False),
        validators=[DataRequired(message=_l("Pick at least one scope"))],
    )
    ttl_days = IntegerField(
        _l("Expires in days"),
        validators=[Optional(), NumberRange(min=1, max=MAX_TTL_DAYS)],
        description=_l("Leave empty for a token that never expires"),
    )
    submit = SubmitField(_l("Create token"))


class RevokeTokenForm(FlaskForm):
    """Nothing but the CSRF token, so revoking cannot be triggered from
    another site. Rendered once per row on the token list."""

    submit = SubmitField(_l("Revoke"))
