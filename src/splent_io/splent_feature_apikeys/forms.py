from flask_babel import lazy_gettext as _l
from flask_wtf import FlaskForm
from wtforms import IntegerField, SelectMultipleField, StringField, SubmitField
from wtforms.validators import DataRequired, Length, NumberRange, Optional
from wtforms.widgets import CheckboxInput, ListWidget

from splent_io.splent_feature_apikeys.scopes import default_scopes, scope_choices
from splent_io.splent_feature_apikeys.services import MAX_TTL_DAYS


class ApiTokenForm(FlaskForm):
    """The create-a-token form on /developer/tokens/new."""

    name = StringField(
        _l("Name"),
        validators=[DataRequired(), Length(max=128)],
        description=_l("Something that tells you later what this token is for"),
    )
    scopes = SelectMultipleField(
        _l("Scopes"),
        # Callables, so every form built asks the registry and the settings
        # of the app answering. A fixed list here would be frozen when the
        # class is defined, before any feature has registered a scope.
        choices=scope_choices,
        default=default_scopes,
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
