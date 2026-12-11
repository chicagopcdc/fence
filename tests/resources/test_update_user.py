from unittest import mock

import flask
import pytest
from gen3authz.client.arborist.errors import ArboristError

from fence.errors import UserError
from fence.resources import user as user_resource


@pytest.fixture
def app():
    app = flask.Flask(__name__)
    app.arborist = mock.MagicMock()
    app.mailchimp = mock.MagicMock()
    return app


@pytest.fixture
def user():
    return mock.MagicMock(username="user@example.com", additional_info=None)


@pytest.fixture
def patched():
    with mock.patch.object(user_resource, "udm") as udm, mock.patch.object(
        user_resource, "register_arborist_user"
    ) as register, mock.patch.object(
        user_resource, "get_user_info", return_value={"ok": True}
    ):
        yield udm, register


def run_update(app, user, info):
    with app.app_context():
        flask.g.user = user
        return user_resource.update_user(mock.MagicMock(), info)


def new_user(app):
    app.arborist.get_user.side_effect = ArboristError("not found", 404)


INFO = {"firstName": "Foo", "lastName": "Bar"}


def test_new_user_is_registered_and_subscribed(app, user, patched):
    udm, register = patched
    new_user(app)
    assert run_update(app, user, INFO) == {"ok": True}
    register.assert_called_once_with(user)
    udm.update_user.assert_called_once()
    app.mailchimp.subscribe.assert_called_once_with(
        email="user@example.com", first_name="Foo", last_name="Bar"
    )


def test_existing_user_is_not_subscribed_again(app, user, patched):
    udm, register = patched
    run_update(app, user, INFO)
    register.assert_not_called()
    app.mailchimp.subscribe.assert_not_called()
    udm.update_user.assert_called_once()


def test_mailchimp_failure_does_not_fail_registration(app, user, patched):
    udm, _ = patched
    new_user(app)
    app.mailchimp.subscribe.side_effect = Exception("mailchimp down")
    assert run_update(app, user, INFO) == {"ok": True}
    udm.update_user.assert_called_once()


def test_missing_mailchimp_config_does_not_fail_registration(app, user, patched):
    udm, register = patched
    new_user(app)
    app.mailchimp = None
    assert run_update(app, user, INFO) == {"ok": True}
    register.assert_called_once_with(user)
    udm.update_user.assert_called_once()


def test_new_user_without_info_is_a_user_error(app, user, patched):
    udm, register = patched
    new_user(app)
    with pytest.raises(UserError):
        run_update(app, user, {})
    register.assert_not_called()
    udm.update_user.assert_not_called()


def test_other_arborist_errors_are_raised(app, user, patched):
    app.arborist.get_user.side_effect = ArboristError("boom", 500)
    with pytest.raises(ArboristError):
        run_update(app, user, INFO)
