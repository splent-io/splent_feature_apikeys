from flask_babel import lazy_gettext as _l
from flask_wtf import FlaskForm
from wtforms import IntegerField, SelectMultipleField, StringField, SubmitField
from wtforms.validators import (
    DataRequired,
    Length,
    NumberRange,
    StopValidation,
)
from wtforms.widgets import CheckboxInput, ListWidget

from splent_io.splent_feature_apikeys.scopes import default_scopes, scope_choices
from splent_io.splent_feature_apikeys.services import max_ttl_days, no_expiry_allowed


class TokenLife:
    """The life a token may be given, as the app answering allows it when
    the form is checked: 1 to APIKEYS_MAX_TTL_DAYS days, and empty only
    where the product issues tokens that never expire. A NumberRange or an
    Optional here would be frozen when the class is defined."""

    def __call__(self, form, field):
        typed = field.raw_data[0].strip() if field.raw_data else ""
        if not typed:
            if no_expiry_allowed():
                field.errors[:] = []
                raise StopValidation()
            raise StopValidation(_l("Say in how many days the token expires"))
        if field.data is None:
            # Not a whole number: the field has said so already.
            raise StopValidation()
        NumberRange(min=1, max=max_ttl_days())(form, field)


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
    # What the page says under it depends on the product too (new.html).
    ttl_days = IntegerField(_l("Expires in days"), validators=[TokenLife()])
    submit = SubmitField(_l("Create token"))


class RevokeTokenForm(FlaskForm):
    """Nothing but the CSRF token, so revoking cannot be triggered from
    another site. Rendered once per row on the token list."""

    submit = SubmitField(_l("Revoke"))


class RevokeAllTokensForm(FlaskForm):
    """Nothing but the CSRF token, for revoking every token of an account
    at once: on its owner's token list, and on the administrators' page."""

    submit = SubmitField(_l("Revoke all"))
