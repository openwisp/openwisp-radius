from unittest.mock import patch

from django.core.checks import ERROR
from django.core.exceptions import ImproperlyConfigured, ValidationError
from django.db import connection
from django.test import TestCase

from openwisp_radius import checks
from openwisp_radius import settings as app_settings
from openwisp_radius.registration import (
    register_registration_method,
    unregister_registration_method,
    validate_user_settable_registration_methods,
)
from openwisp_radius.utils import load_model


class TestChecks(TestCase):
    @patch("openwisp_radius.settings.SOCIAL_REGISTRATION_CONFIGURED", False)
    def test_check_social_registration_enabled(self):
        with patch("openwisp_radius.settings.SOCIAL_REGISTRATION_ENABLED", False):
            error_list = checks.check_social_registration_enabled(None)
            self.assertEqual(len(error_list), 0)

        with patch("openwisp_radius.settings.SOCIAL_REGISTRATION_ENABLED", True):
            error_list = checks.check_social_registration_enabled(None)
            self.assertEqual(len(error_list), 1)
            error = error_list.pop()
            self.assertEqual(error.msg, "Improperly Configured")
            self.assertIn("OPENWISP_RADIUS_SOCIAL_REGISTRATION_ENABLED", error.hint)

    @patch("openwisp_radius.settings.SAML_REGISTRATION_CONFIGURED", False)
    def test_check_saml_registration_enabled(self):
        with patch("openwisp_radius.settings.SAML_REGISTRATION_ENABLED", False):
            error_list = checks.check_saml_registration_enabled(None)
            self.assertEqual(len(error_list), 0)

        with patch("openwisp_radius.settings.SAML_REGISTRATION_ENABLED", True):
            error_list = checks.check_saml_registration_enabled(None)
            self.assertEqual(len(error_list), 1)
            error = error_list.pop()
            self.assertEqual(error.msg, "Improperly Configured")
            self.assertIn("OPENWISP_RADIUS_SAML_REGISTRATION_ENABLED", error.hint)

    def test_check_user_settable_registration_methods(self):
        with self.subTest("default methods are valid and preserve order"):
            choices = validate_user_settable_registration_methods(
                ["", "email", "mobile_phone"]
            )
            self.assertEqual(
                choices,
                [
                    ("", "Unspecified"),
                    ("email", "Email"),
                    ("mobile_phone", "Mobile phone"),
                ],
            )
            with patch(
                "openwisp_radius.settings.USER_SETTABLE_REGISTRATION_METHODS",
                ["", "email", "mobile_phone"],
            ):
                error_list = checks.check_user_settable_registration_methods(None)
                self.assertEqual(len(error_list), 0)

        with self.subTest("non list or tuple is rejected"):
            with self.assertRaises(ImproperlyConfigured) as error:
                validate_user_settable_registration_methods("email")
            self.assertEqual("list or tuple" in str(error.exception), True)
            with patch(
                "openwisp_radius.settings.USER_SETTABLE_REGISTRATION_METHODS",
                "email",
            ):
                error_list = checks.check_user_settable_registration_methods(None)
                self.assertEqual(len(error_list), 1)
                self.assertEqual(error_list[0].msg, "Improperly Configured")
                self.assertEqual(
                    "list or tuple" in error_list[0].hint,
                    True,
                )

        with self.subTest("duplicate methods are rejected"):
            with self.assertRaises(ImproperlyConfigured) as error:
                validate_user_settable_registration_methods(["email", "email"])
            self.assertEqual("duplicate" in str(error.exception), True)
            with patch(
                "openwisp_radius.settings.USER_SETTABLE_REGISTRATION_METHODS",
                ["email", "email"],
            ):
                error_list = checks.check_user_settable_registration_methods(None)
                self.assertEqual(len(error_list), 1)
                self.assertEqual(error_list[0].msg, "Improperly Configured")
                self.assertEqual("duplicate" in error_list[0].hint, True)

        with self.subTest("unknown methods are rejected"):
            with self.assertRaises(ImproperlyConfigured) as error:
                validate_user_settable_registration_methods(["not_registered_method"])
            self.assertEqual("unknown" in str(error.exception), True)
            with patch(
                "openwisp_radius.settings.USER_SETTABLE_REGISTRATION_METHODS",
                ["not_registered_method"],
            ):
                error_list = checks.check_user_settable_registration_methods(None)
                self.assertEqual(len(error_list), 1)
                self.assertEqual(error_list[0].msg, "Improperly Configured")
                self.assertEqual("unknown" in error_list[0].hint, True)

        custom_method = "custom_identity"
        register_registration_method(custom_method, "Custom Identity", fail_loud=False)
        try:
            with self.subTest("custom registered methods are accepted"):
                choices = validate_user_settable_registration_methods(
                    ["", custom_method, "email"]
                )
                self.assertEqual(
                    choices,
                    [
                        ("", "Unspecified"),
                        (custom_method, "Custom Identity"),
                        ("email", "Email"),
                    ],
                )
                with patch(
                    "openwisp_radius.settings.USER_SETTABLE_REGISTRATION_METHODS",
                    [custom_method],
                ):
                    error_list = checks.check_user_settable_registration_methods(None)
                    self.assertEqual(len(error_list), 0)
        finally:
            unregister_registration_method(custom_method, fail_loud=False)

    def test_group_timeout_cannot_exceed_retention(self):
        group = load_model("RadiusGroup").objects.first()
        reply = load_model("RadiusGroupReply")(
            group=group, attribute="Session-Timeout", value="86401"
        )
        with patch("openwisp_radius.settings.ACCOUNTING_RETENTION_DAYS", 1):

            with self.subTest("timeout above retention is rejected"):
                with self.assertRaises(ValidationError) as error:
                    reply.full_clean()
                self.assertIn("value", error.exception.message_dict)

            with self.subTest("zero timeout is accepted"):
                reply.value = "0"
                reply.full_clean()

            with self.subTest("timeout equal to retention is accepted"):
                reply.value = "86400"
                reply.full_clean()

            with self.subTest("negative timeout is rejected"):
                reply.value = "-1"
                with self.assertRaises(ValidationError) as error:
                    reply.full_clean()
                self.assertIn("value", error.exception.message_dict)

            with self.subTest("non-integer timeout is rejected"):
                reply.value = "not-an-integer"
                with self.assertRaises(ValidationError) as error:
                    reply.full_clean()
                self.assertIn("value", error.exception.message_dict)

    def test_database_check_reports_saved_timeout_exceeding_retention(self):
        group = load_model("RadiusGroup").objects.first()
        reply = load_model("RadiusGroupReply").objects.create(
            group=group, attribute="Session-Timeout", value="86401"
        )
        with patch("openwisp_radius.settings.ACCOUNTING_RETENTION_DAYS", 1):
            errors = checks.check_group_session_timeouts(None, databases=["default"])
        self.assertEqual(len(errors), 1)
        self.assertEqual(
            errors[0].msg,
            f'Organization "{group.organization}" group "{group}" in database '
            f'"default" has Session-Timeout "{reply.value}", '
            "outside the allowed range 0 to 86400.",
        )
        self.assertEqual(errors[0].level, ERROR)
        self.assertEqual(errors[0].id, "openwisp_radius.E001")

    def test_group_timeout_respects_radius_limit_with_indefinite_retention(self):
        group = load_model("RadiusGroup").objects.first()
        reply = load_model("RadiusGroupReply")(
            group=group, attribute="Session-Timeout", value=str(2**32 - 1)
        )
        with patch("openwisp_radius.settings.ACCOUNTING_RETENTION_DAYS", None):
            reply.full_clean()
            reply.value = str(2**32)
            with self.assertRaises(ValidationError):
                reply.full_clean()

    def test_database_check_skips_missing_group_reply_table(self):
        group = load_model("RadiusGroup").objects.first()
        load_model("RadiusGroupReply").objects.create(
            group=group, attribute="Session-Timeout", value="86401"
        )
        with patch("django.db.connection.introspection.table_names", return_value=[]):
            with patch("openwisp_radius.settings.ACCOUNTING_RETENTION_DAYS", 1):
                errors = checks.check_group_session_timeouts(
                    None, databases=["default"]
                )
        self.assertEqual(errors, [])

    def test_database_check_uses_requested_alias(self):
        group = load_model("RadiusGroup").objects.first()
        reply_model = load_model("RadiusGroupReply")
        reply_model.objects.create(
            group=group, attribute="Session-Timeout", value="86401"
        )
        replies = reply_model.objects.all()
        with patch(
            "openwisp_radius.checks.connections",
            {"radius": connection},
        ):
            with patch.object(
                reply_model.objects, "using", return_value=replies
            ) as using:
                with patch("openwisp_radius.settings.ACCOUNTING_RETENTION_DAYS", 1):
                    errors = checks.check_group_session_timeouts(
                        None, databases=["radius"]
                    )
        using.assert_called_once_with("radius")
        self.assertEqual(len(errors), 1)
        self.assertIn('database "radius"', errors[0].msg)

    @patch("openwisp_radius.settings.ACCOUNTING_RETENTION_DAYS", 1)
    def test_qualified_group_timeout_cannot_exceed_retention(self):
        group = load_model("RadiusGroup").objects.first()
        reply = load_model("RadiusGroupReply")(
            group=group, attribute="reply:Session-Timeout", value="86401"
        )
        with self.assertRaises(ValidationError):
            reply.full_clean()

    def test_accounting_retention_requires_positive_whole_days_or_none(self):
        message = (
            "OPENWISP_RADIUS_ACCOUNTING_RETENTION_DAYS must be None "
            "or a positive integer."
        )
        with self.subTest("negative days"):
            with self.assertRaisesMessage(ImproperlyConfigured, message):
                app_settings.validate_accounting_retention(-1)

        with self.subTest("zero days"):
            with self.assertRaisesMessage(ImproperlyConfigured, message):
                app_settings.validate_accounting_retention(0)

        with self.subTest("fractional days"):
            with self.assertRaisesMessage(ImproperlyConfigured, message):
                app_settings.validate_accounting_retention(1.5)

        with self.subTest("string days"):
            with self.assertRaisesMessage(ImproperlyConfigured, message):
                app_settings.validate_accounting_retention("5")

        with self.subTest("boolean"):
            with self.assertRaisesMessage(ImproperlyConfigured, message):
                app_settings.validate_accounting_retention(True)
        self.assertEqual(app_settings.validate_accounting_retention(None), None)
        self.assertEqual(app_settings.validate_accounting_retention(5), 5)

    def test_database_check_skips_legacy_group_reply_schema(self):
        with connection.cursor() as cursor:
            cursor.execute("ALTER TABLE radgroupreply RENAME TO saved_radgroupreply")
            cursor.execute(
                "CREATE TABLE radgroupreply (id INTEGER PRIMARY KEY, "
                "groupname VARCHAR(64), attribute VARCHAR(64), "
                "op VARCHAR(2), value VARCHAR(253))"
            )
        try:
            errors = checks.check_group_session_timeouts(None, databases=["default"])
            self.assertEqual(errors, [])
        finally:
            with connection.cursor() as cursor:
                cursor.execute("DROP TABLE radgroupreply")
                cursor.execute(
                    "ALTER TABLE saved_radgroupreply RENAME TO radgroupreply"
                )
