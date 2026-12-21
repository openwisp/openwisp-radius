from datetime import timedelta
from unittest import mock
from uuid import uuid4

from allauth.account.models import EmailAddress
from celery import Celery
from celery.contrib.testing.worker import start_worker
from celery.exceptions import SoftTimeLimitExceeded
from django.conf import settings
from django.contrib.auth import get_user_model
from django.core import mail, management
from django.test.utils import override_settings
from django.utils.timezone import now
from freezegun import freeze_time

from openwisp_radius import tasks
from openwisp_utils.tests import capture_any_output, capture_stdout

from .. import settings as app_settings
from ..coa import ChangeOfAuthorizationManager
from ..radclient.client import RadClient
from ..utils import load_model
from . import _RADACCT, FileMixin
from .mixins import BaseTestCase

User = get_user_model()
RadiusAccounting = load_model("RadiusAccounting")
RadiusBatch = load_model("RadiusBatch")
RadiusPostAuth = load_model("RadiusPostAuth")
RegisteredUser = load_model("RegisteredUser")


class TestTasks(FileMixin, BaseTestCase):
    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        app = Celery("openwisp2")
        app.config_from_object("django.conf:settings", namespace="CELERY")
        app.autodiscover_tasks()
        cls.celery_worker = start_worker(app)

    def _create_radius_accounting_session(
        self, organization, nas_ip_address, unique_id
    ):
        options = _RADACCT.copy()
        options.update(
            {
                "organization": organization,
                "nas_ip_address": nas_ip_address,
                "unique_id": unique_id,
            }
        )
        return self._create_radius_accounting(**options)

    def test_process_radius_batch_logs_missing_batch_and_returns(self):
        batch_id = uuid4()

        with mock.patch("openwisp_radius.tasks.logger.warning") as mocked_warning:
            result = tasks.process_radius_batch(batch_id=batch_id)

        self.assertEqual(result, None)
        mocked_warning.assert_called_once()
        self.assertIn(
            f'process_radius_batch("{batch_id}") failed', mocked_warning.call_args[0][0]
        )

    @mock.patch.object(RadiusBatch, "process")
    def test_process_radius_batch_logs_soft_time_limit(self, mocked_process):
        batch = self._create_radius_batch(
            strategy="prefix", prefix="test-soft-limit", name="soft-limit"
        )
        mocked_process.side_effect = SoftTimeLimitExceeded()

        with mock.patch("openwisp_radius.tasks.logger.error") as mocked_error:
            result = tasks.process_radius_batch(batch_id=batch.pk)

        self.assertEqual(result, None)
        mocked_process.assert_called_once_with(number_of_users=None, is_async=True)
        mocked_error.assert_called_once()
        self.assertIn(f"ID: {batch.pk}", mocked_error.call_args[0][0])

    @freeze_time("1998-01-28")
    def _get_user_from_radius_batch(self, **kwargs):
        reader = [["sample", "admin", "user@openwisp.com", "SampleName", "Lastname"]]
        options = dict(
            name="test",
            strategy="csv",
            csvfile=self._get_csvfile(reader),
            expiration_date=now().date(),
        )
        options.update(kwargs)
        batch = self._create_radius_batch(**options)
        batch.add(reader)
        return batch.users.first()

    @capture_stdout()
    def test_cleanup_stale_radacct(self):
        options = _RADACCT.copy()
        options["unique_id"] = "118"
        self._create_radius_accounting(**options)
        result = tasks.cleanup_stale_radacct.delay(30)
        self.assertTrue(result.successful())
        session = RadiusAccounting.objects.get(unique_id="118")
        self.assertNotEqual(session.stop_time, None)
        self.assertNotEqual(session.session_time, None)
        self.assertEqual(session.update_time, session.stop_time)

    @capture_stdout()
    def test_delete_old_radiusbatch_users(self):
        self._get_user_from_radius_batch()
        self.assertEqual(User.objects.all().count(), 1)

        with self.subTest('Ensure first argument is "older_than_month"'):
            # The first argument should be processed as "older_than_month"
            # to maintain backward compatibility.
            result = tasks.delete_old_radiusbatch_users.delay(30)
            self.assertTrue(result.successful())
            self.assertEqual(User.objects.all().count(), 0)

        with self.subTest('Test "older_than_days" keyword argument'):
            self._get_user_from_radius_batch(
                name="test-older-than-days",
                expiration_date=(now() - timedelta(days=31)),
            )
            self.assertEqual(User.objects.all().count(), 1)
            result = tasks.delete_old_radiusbatch_users.delay(older_than_days=30)
            self.assertTrue(result.successful())
            self.assertEqual(User.objects.all().count(), 0)

        with self.subTest("Test with both positional arguments"):
            self._get_user_from_radius_batch(
                name="test-argument-precedence",
                expiration_date=(now() - timedelta(days=31)),
            )
            self.assertEqual(User.objects.all().count(), 1)
            # Precedence should be given to "older_than_days" (second argument).
            # Hence, the user should NOT be deleted.
            result = tasks.delete_old_radiusbatch_users.delay(1, 60)
            self.assertTrue(result.successful())
            self.assertEqual(User.objects.all().count(), 1)

            # Precedence should be given to "older_than_days" (second argument).
            # Hence, the user should be deleted.
            result = tasks.delete_old_radiusbatch_users.delay(2, 30)
            self.assertTrue(result.successful())
            self.assertEqual(User.objects.all().count(), 0)

    @capture_any_output()
    def test_delete_old_postauth(self):
        options = dict(username="steve", password="jones", reply="value2")
        self._create_radius_postauth(**options)
        RadiusPostAuth.objects.filter(username="steve").update(date="2018-01-31")
        result = tasks.delete_old_postauth.delay(3)
        self.assertTrue(result.successful())
        self.assertEqual(RadiusPostAuth.objects.filter(username="steve").count(), 0)

    @capture_any_output()
    def test_delete_old_radacct(self):
        options = _RADACCT.copy()
        options["stop_time"] = "2017-06-10 11:50:00"
        options["update_time"] = "2017-03-10 11:50:00"
        options["unique_id"] = "666"
        self._create_radius_accounting(**options)
        result = tasks.delete_old_radacct.delay(3)
        self.assertTrue(result.successful())
        self.assertEqual(RadiusAccounting.objects.filter(unique_id="666").count(), 0)

    @capture_stdout()
    def test_delete_unverified_users(self):
        path = self._get_path("static/test_batch.csv")
        options = dict(
            organization=self.default_org.slug,
            file=path,
            name="test",
        )
        management.call_command("batch_add_users", **options)
        User.objects.update(date_joined=now() - timedelta(days=3))
        for user in User.objects.all():
            user.registered_users.update(is_verified=False, method="email")
        self.assertEqual(User.objects.count(), 3)
        tasks.delete_unverified_users.delay(older_than_days=2)
        self.assertEqual(User.objects.count(), 0)

    @mock.patch("openwisp_radius.tasks.logger")
    @mock.patch("openwisp_radius.utils.logger")
    @mock.patch("django.utils.translation.activate")
    def test_send_login_email(self, translation_activate, utils_logger, task_logger):
        accounting_data = _RADACCT.copy()
        organization = self._get_org()
        accounting_data["organization"] = organization.id
        total_mails = len(mail.outbox)
        radius_settings = organization.radius_settings

        with self.subTest("do not send email if username is invalid"):
            tasks.send_login_email.delay(accounting_data)
            self.assertEqual(len(mail.outbox), total_mails)
            username = accounting_data.get("username")
            task_logger.warning.assert_called_with(
                f'user with username "{username}" does not exists'
            )

        user = self._get_user()
        accounting_data["username"] = user.username

        with self.subTest(
            "do not send mail if login_url does not exists for the organization"
        ):
            tasks.send_login_email.delay(accounting_data)
            self.assertEqual(len(mail.outbox), total_mails)
            utils_logger.debug.assert_called_with(
                f"login_url is not defined for {organization.name} organization"
            )
            translation_activate.assert_not_called()

        radius_settings = organization.radius_settings
        radius_settings.login_url = "https://wifi.openwisp.org/default/login/"
        radius_settings.save(update_fields=["login_url"])
        total_mails = len(mail.outbox)

        with self.subTest("do not send mail if user is not a member of organization"):
            tasks.send_login_email.delay(accounting_data)
            self.assertEqual(len(mail.outbox), total_mails)
            utils_logger.warning.assert_called_with(
                f'user with username "{user.username}" is '
                f'not member of "{organization.name}"'
            )
            translation_activate.assert_not_called()

        self._create_org_user()

        with self.subTest(
            "it should send mail if login_url exists for the organization"
        ):
            tasks.send_login_email.delay(accounting_data)
            self.assertEqual(len(mail.outbox), total_mails + 1)
            email = mail.outbox.pop()
            self.assertRegex(
                "".join(email.alternatives[0][0].splitlines()),
                '<a href=".*?sesame=.*">.*Manage Session.*<\/a>',
            )
            self.assertIn(
                "A new session has been started for your account:" f" {user.username}",
                " ".join(email.alternatives[0][0].split()),
            )
            self.assertIn(
                "You can review your session to find out how much time"
                " and/or traffic has been used or you can terminate the session",
                " ".join(email.alternatives[0][0].split()),
            )
            self.assertNotIn(
                "Note: this link is valid only for an hour from now",
                " ".join(email.alternatives[0][0].split()),
            )
            translation_activate.assert_called_with(user.language)

        translation_activate.reset_mock()

        with override_settings(SESAME_MAX_AGE=2 * 60 * 60):
            with self.subTest(
                "it should check expiration text is present when SESAME_MAX_AGE is set"
            ):
                tasks.send_login_email.delay(accounting_data)
                self.assertEqual(len(mail.outbox), total_mails + 1)
                email = mail.outbox.pop()
                self.assertIn(
                    "Note: this link is valid only for an hour from now",
                    " ".join(email.alternatives[0][0].split()),
                )
                translation_activate.assert_called_with(user.language)

            translation_activate.reset_mock()

        with self.subTest("it should send mail in user language preference"):
            user.language = "it"
            user.save(update_fields=["language"])
            tasks.send_login_email.delay(accounting_data)
            self.assertRegex(
                "".join(email.alternatives[0][0].splitlines()),
                '<a href=".*?sesame=.*">.*Manage Session.*<\/a>',
            )
            self.assertEqual(translation_activate.call_args_list[0][0][0], "it")
            self.assertEqual(
                translation_activate.call_args_list[1][0][0],
                getattr(settings, "LANGUAGE_CODE"),
            )

        translation_activate.reset_mock()
        total_mails = len(mail.outbox)

        with self.subTest("user has multiple verified email addresses"):
            EmailAddress.objects.create(
                user=user, email="tester-change@example.com", verified=True
            )
            tasks.send_login_email.delay(accounting_data)
            self.assertEqual(len(mail.outbox), total_mails + 1)

        translation_activate.reset_mock()
        total_mails = len(mail.outbox)

        with self.subTest("do not send email to unverified email address"):
            user.emailaddress_set.update(verified=False)
            tasks.send_login_email.delay(accounting_data)
            self.assertEqual(len(mail.outbox), total_mails)

        user.emailaddress_set.update(verified=True)

        with self.subTest("do not fail if radius_settings missing"):
            organization.radius_settings.delete()
            tasks.send_login_email.delay(accounting_data)
            self.assertEqual(len(mail.outbox), total_mails)
            utils_logger.warning.assert_called_with(
                f'Organization "{organization.name}" does not '
                "have any OpenWISP RADIUS settings configured"
            )
            translation_activate.assert_not_called()

    @mock.patch.object(app_settings, "UNVERIFY_INACTIVE_USERS", 30)
    def test_unverify_inactive_users(self, *args):
        """
        Checks that inactive users are unverified after the days
        configured in OPENWISP_RADIUS_UNVERIFY_INACTIVE_USERS setting,
        here 30 days.

        Only non-staff users that do not have unspecified(''), manual
        and email registration methods are considered.
        """
        today = now()
        admin = self._create_admin(last_login=today - timedelta(days=90))
        active_user = self._create_org_user().user
        unspecified_user = self._create_org_user(
            user=self._create_user(
                username="unspecified_user", email="unspecified_user@example.com"
            )
        ).user
        manually_registered_user = self._create_org_user(
            user=self._create_user(
                username="manually_registered_user",
                email="manually_registered_user@example.com",
            )
        ).user
        email_registered_user = self._create_org_user(
            user=self._create_user(
                username="email_registered_user",
                email="email_registered_user@example.com",
            )
        ).user
        mobile_registered_user = self._create_org_user(
            user=self._create_user(
                username="mobile_registered_user",
                email="mobile_registered_user@example.com",
            )
        ).user

        User.objects.filter(id=active_user.id).update(last_login=today)
        User.objects.exclude(id=active_user.id).update(
            last_login=today - timedelta(days=60)
        )
        RegisteredUser.objects.create(
            user=admin, organization=self.default_org, is_verified=True
        )
        RegisteredUser.objects.create(
            user=active_user, organization=self.default_org, is_verified=True
        )
        RegisteredUser.objects.create(
            user=unspecified_user,
            organization=self.default_org,
            method="",
            is_verified=True,
        )
        RegisteredUser.objects.create(
            user=manually_registered_user,
            organization=self.default_org,
            method="manual",
            is_verified=True,
        )
        RegisteredUser.objects.create(
            user=email_registered_user,
            organization=self.default_org,
            method="email",
            is_verified=True,
        )
        RegisteredUser.objects.create(
            user=mobile_registered_user,
            organization=self.default_org,
            method="mobile_phone",
            is_verified=True,
        )

        tasks.unverify_inactive_users.delay()
        admin.refresh_from_db()
        active_user.refresh_from_db()
        unspecified_user.refresh_from_db()
        manually_registered_user.refresh_from_db()
        email_registered_user.refresh_from_db()
        mobile_registered_user.refresh_from_db()
        self.assertEqual(
            admin.registered_users.get(organization=self.default_org).is_verified,
            True,
        )
        self.assertEqual(
            active_user.registered_users.get(organization=self.default_org).is_verified,
            True,
        )
        self.assertEqual(
            unspecified_user.registered_users.get(
                organization=self.default_org
            ).is_verified,
            True,
        )
        self.assertEqual(
            manually_registered_user.registered_users.get(
                organization=self.default_org
            ).is_verified,
            True,
        )
        self.assertEqual(
            email_registered_user.registered_users.get(
                organization=self.default_org
            ).is_verified,
            True,
        )
        self.assertEqual(
            mobile_registered_user.registered_users.get(
                organization=self.default_org
            ).is_verified,
            False,
        )

    @mock.patch.object(app_settings, "DELETE_INACTIVE_USERS", 30)
    def test_delete_inactive_users(self, *args):
        today = now()
        inactive_date = today - timedelta(days=60)
        admin = self._create_admin(last_login=inactive_date)
        user1 = self._create_org_user().user
        user2 = self._create_org_user(
            user=self._create_user(username="user2", email="user2@example.com")
        ).user
        user3 = self._create_org_user(
            user=self._create_user(username="user3", email="user3@example.com")
        ).user
        User.objects.filter(id=user1.id).update(last_login=today)
        User.objects.filter(id=user2.id).update(last_login=inactive_date)
        User.objects.filter(id=user3.id).update(
            last_login=None, date_joined=inactive_date
        )

        tasks.delete_inactive_users.delay()
        self.assertEqual(User.objects.filter(id__in=[admin.id, user1.id]).count(), 2)
        self.assertEqual(User.objects.filter(id__in=[user2.id, user3.id]).count(), 0)

    @mock.patch.object(RadClient, "perform_disconnect", return_value=True)
    def test_disconnect_organization_sessions(self, mocked_disconnect):
        org = self._get_org()
        org.radius_settings.coa_enabled = True
        org.radius_settings.save()
        self._create_nas(
            name="10.8.0.0/24",
            organization=org,
            short_name="test",
            type="Virtual",
            secret="testing123",
        )
        session = self._create_radius_accounting_session(
            org, "10.8.0.1", "disconnect-1"
        )
        org.is_active = False
        org.save()
        tasks.disconnect_organization_sessions.delay(organization_id=str(org.pk))

        session.refresh_from_db()
        self.assertNotEqual(session.stop_time, None)
        self.assertEqual(session.terminate_cause, "Admin-Reset")
        mocked_disconnect.assert_called_once_with({"User-Name": session.username})

    def test_disconnect_session_returns_false_when_nas_rejects_request(self):
        org = self._get_org()
        session = self._create_radius_accounting_session(
            org, "10.8.0.1", "disconnect-rejected"
        )

        with (
            mock.patch.object(
                ChangeOfAuthorizationManager,
                "get_radsecret_from_radacct",
                return_value="testing123",
            ),
            mock.patch("openwisp_radius.coa.RadClient") as mocked_radclient,
            mock.patch("openwisp_radius.coa.logger.warning") as mocked_warning,
        ):
            mocked_radclient.return_value.perform_disconnect.return_value = False
            result = ChangeOfAuthorizationManager().disconnect_session(session)

        self.assertEqual(result, False)
        mocked_warning.assert_called_once_with(
            f'Failed to disconnect "{session.unique_id}".'
        )
        mocked_radclient.assert_called_once_with(
            host=session.nas_ip_address, radsecret="testing123"
        )
        mocked_radclient.return_value.perform_disconnect.assert_called_once_with(
            {"User-Name": session.username}
        )

    @mock.patch.object(RadClient, "perform_disconnect")
    def test_disconnect_organization_sessions_coa_disabled(self, mocked_disconnect):
        org = self._get_org()
        org.radius_settings.coa_enabled = False
        org.radius_settings.save()
        session = self._create_radius_accounting_session(
            org, "10.8.0.1", "disconnect-2"
        )
        org.is_active = False
        org.save()
        tasks.disconnect_organization_sessions.delay(organization_id=str(org.pk))

        session.refresh_from_db()
        self.assertEqual(session.stop_time, None)
        mocked_disconnect.assert_not_called()

    @mock.patch.object(ChangeOfAuthorizationManager, "disconnect_session")
    def test_disconnect_preserves_accounting_stop_received_during_request(
        self, mocked_disconnect
    ):
        org = self._get_org()
        org.radius_settings.coa_enabled = True
        org.radius_settings.save()
        options = _RADACCT.copy()
        options.update(
            organization=org,
            nas_ip_address="10.8.0.1",
            unique_id="race",
            start_time=now(),
        )
        session = self._create_radius_accounting(**options)
        org.is_active = False
        org.save()
        stop_time = now()

        def receive_stop(session):
            RadiusAccounting.objects.filter(pk=session.pk).update(
                stop_time=stop_time, terminate_cause="User-Request"
            )
            return True

        mocked_disconnect.side_effect = receive_stop
        with mock.patch.object(
            RadiusAccounting, "emit_radius_accounting_closed"
        ) as emit:
            tasks.disconnect_organization_sessions(organization_id=str(org.pk))
        session.refresh_from_db()
        self.assertEqual(session.stop_time, stop_time)
        self.assertEqual(session.terminate_cause, "User-Request")
        emit.assert_not_called()

    @mock.patch.object(RadClient, "perform_disconnect")
    def test_disconnect_organization_sessions_missing_nas_secret(
        self, mocked_disconnect
    ):
        org = self._get_org()
        org.radius_settings.coa_enabled = True
        org.radius_settings.save()
        session = self._create_radius_accounting_session(
            org, "10.8.0.1", "disconnect-3"
        )
        org.is_active = False
        org.save()
        tasks.disconnect_organization_sessions.delay(organization_id=str(org.pk))
        session.refresh_from_db()
        self.assertEqual(session.stop_time, None)
        mocked_disconnect.assert_not_called()

    def test_disconnect_organization_sessions_missing_radius_settings(self):
        org = self._get_org()
        org.radius_settings.delete()
        with self.assertLogs("openwisp_radius.tasks", level="WARNING") as logs:
            org.is_active = False
            org.save()
            tasks.disconnect_organization_sessions.delay(organization_id=str(org.pk))
        self.assertEqual(len(logs.output), 1)
        self.assertIn("does not have any OpenWISP RADIUS settings", logs.output[0])

    def test_disconnect_organization_sessions_missing_organization(self):
        organization_id = uuid4()

        with mock.patch("openwisp_radius.tasks.logger.warning") as mocked_warning:
            tasks.disconnect_organization_sessions(organization_id=str(organization_id))

        mocked_warning.assert_called_once_with(
            f'Organization "{organization_id}" does not exist. Skipping disconnect.'
        )

    @mock.patch.object(
        ChangeOfAuthorizationManager,
        "disconnect_session",
        side_effect=[RuntimeError, True],
    )
    def test_disconnect_organization_sessions_continues_after_error(
        self, mocked_disconnect
    ):
        org = self._get_org()
        org.radius_settings.coa_enabled = True
        org.radius_settings.save()
        org.is_active = False
        org.save()
        failed_session = self._create_radius_accounting_session(
            org, "10.8.0.1", "disconnect-error"
        )
        closed_session = self._create_radius_accounting_session(
            org, "10.8.0.1", "disconnect-success"
        )
        with self.assertLogs("openwisp_radius.tasks", level="ERROR"):
            tasks.disconnect_organization_sessions.delay(organization_id=str(org.pk))
        failed_session.refresh_from_db()
        closed_session.refresh_from_db()
        self.assertEqual(failed_session.stop_time, None)
        self.assertNotEqual(closed_session.stop_time, None)
        self.assertEqual(mocked_disconnect.call_count, 2)

    @mock.patch.object(RadClient, "perform_disconnect", return_value=True)
    @mock.patch.object(ChangeOfAuthorizationManager, "get_radsecret_from_radacct")
    def test_disconnect_organization_sessions_partial_failure(
        self, mocked_get_secret, mocked_disconnect
    ):
        org = self._get_org()
        org.radius_settings.coa_enabled = True
        org.radius_settings.save()

        working_session = self._create_radius_accounting_session(
            org, "10.8.0.1", "disconnect-4"
        )
        unreachable_session = self._create_radius_accounting_session(
            org, "10.9.0.1", "disconnect-5"
        )
        org.is_active = False
        org.save()

        def get_secret_side_effect(rad_acct):
            if rad_acct.pk == working_session.pk:
                return "testing123"
            return None

        mocked_get_secret.side_effect = get_secret_side_effect
        tasks.disconnect_organization_sessions.delay(organization_id=str(org.pk))
        working_session.refresh_from_db()
        unreachable_session.refresh_from_db()
        self.assertEqual(working_session.stop_time is not None, True)
        self.assertEqual(working_session.terminate_cause, "Admin-Reset")
        self.assertEqual(unreachable_session.stop_time, None)
        mocked_disconnect.assert_called_once_with(
            {"User-Name": working_session.username}
        )

    @mock.patch("openwisp_radius.tasks.DISCONNECT_BATCH_SIZE", 2)
    @mock.patch.object(RadClient, "perform_disconnect", return_value=True)
    @mock.patch.object(ChangeOfAuthorizationManager, "get_radsecret_from_radacct")
    def test_disconnect_organization_sessions_batches_bulk_updates(
        self, mocked_get_secret, mocked_disconnect
    ):
        org = self._get_org()
        org.radius_settings.coa_enabled = True
        org.radius_settings.save()
        mocked_get_secret.return_value = "testing123"
        sessions = [
            self._create_radius_accounting_session(org, "10.8.0.1", f"batch-{index}")
            for index in range(3)
        ]
        org.is_active = False
        org.save()
        tasks.disconnect_organization_sessions.delay(organization_id=str(org.pk))
        for session in sessions:
            session.refresh_from_db()
            self.assertNotEqual(session.stop_time, None)
            self.assertEqual(session.terminate_cause, "Admin-Reset")
        self.assertEqual(mocked_disconnect.call_count, 3)

    @mock.patch.object(RadClient, "perform_disconnect")
    def test_disconnect_organization_sessions_reenabled_is_noop(
        self, mocked_disconnect
    ):
        org = self._get_org()
        org.radius_settings.coa_enabled = True
        org.radius_settings.save()
        self._create_nas(
            name="10.8.0.0/24",
            organization=org,
            short_name="test",
            type="Virtual",
            secret="testing123",
        )
        session = self._create_radius_accounting_session(
            org, "10.8.0.1", "disconnect-6"
        )
        org.is_active = False
        org.save()
        org.is_active = True
        org.save()
        tasks.disconnect_organization_sessions.delay(organization_id=str(org.pk))
        session.refresh_from_db()
        self.assertEqual(session.stop_time, None)
        mocked_disconnect.assert_not_called()
