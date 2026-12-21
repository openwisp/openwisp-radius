from unittest import mock

import swapper
from allauth.socialaccount.models import SocialAccount
from django.contrib.auth import get_user_model
from django.contrib.sessions.backends.db import SessionStore
from django.core.exceptions import PermissionDenied, ValidationError
from django.db import IntegrityError
from django.test import RequestFactory
from django.urls import reverse
from django.utils.timezone import localtime
from freezegun import freeze_time
from rest_framework import status
from rest_framework.authtoken.models import Token
from rest_framework.exceptions import ValidationError as DRFValidationError
from sesame import settings as sesame_settings
from sesame.utils import get_token as get_one_time_auth_token_for_user

from openwisp_radius.api import views as api_views
from openwisp_radius.api.serializers import RadiusUserSerializer
from openwisp_users.auth import SESSION_KEY
from openwisp_utils.tests import capture_any_output

from ... import settings as app_settings
from ...utils import load_model
from .. import _TEST_DATE
from ..mixins import ApiTokenMixin, BaseTestCase, BaseTransactionTestCase

RadiusToken = load_model("RadiusToken")
RegisteredUser = load_model("RegisteredUser")
PhoneToken = load_model("PhoneToken")
OrganizationRadiusSettings = load_model("OrganizationRadiusSettings")
OrganizationUser = swapper.load_model("openwisp_users", "OrganizationUser")
User = get_user_model()


class TestApiUserToken(ApiTokenMixin, BaseTestCase):
    def _get_url(self):
        return reverse("radius:user_auth_token", args=[self.default_org.slug])

    def _post_credentials(self):
        with self.assertNumQueries(22):
            return self.client.post(
                self._get_url(), {"username": "tester", "password": "tester"}
            )

    def _user_auth_token_helper(self, username):
        response = self._post_credentials()
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.data["key"], Token.objects.first().key)
        self.assertEqual(
            response.data["radius_user_token"],
            RadiusToken.objects.first().key,
        )
        self.assertTrue(response.data["is_active"])
        self.assertIn("is_verified", response.data)
        self.assertIn("method", response.data)
        self.assertIn("radius_user_token", response.data)
        return response

    def test_user_auth_token_200(self):
        org_user = self._get_org_user()

        with self.subTest("login with username"):
            self._user_auth_token_helper(org_user.user.username)

        with self.subTest("login with email"):
            self._user_auth_token_helper(org_user.user.email)

        with self.subTest("login with phone_number"):
            org_user.user.phone_number = "+23767778243"
            org_user.save()
            self._user_auth_token_helper(org_user.user.phone_number)

    def test_sesame_login_issues_external_radius_token(self):
        user = self._get_org_user().user
        token = get_one_time_auth_token_for_user(user)
        response = self.client.post(
            self._get_url(),
            HTTP_AUTHORIZATION=f"{sesame_settings.TOKEN_NAME} {token}",
        )
        self.assertEqual(response.status_code, 200)
        user.refresh_from_db()
        self.assertFalse(user.password_based_token)
        self.assertEqual(RadiusToken.objects.get(user=user).password_based, False)

    def test_user_language_preference_stored(self):
        test_user = self._get_user()
        self.assertEqual(test_user.language, "en-gb")
        self.client.post(
            self._get_url(),
            {"username": "tester", "password": "tester"},
            HTTP_ACCEPT_LANGUAGE="it",
        )
        test_user.refresh_from_db()
        self.assertEqual(test_user.language, "it")

    def test_user_auth_token_with_second_organization(self):
        api_views.renew_required = False
        self._get_org_user()
        self.org2 = self._create_org(**{"name": "test", "slug": "test"})
        self._create_org_user(**{"organization": self.org2})
        for org_slug in [self.default_org.slug, self.org2.slug]:
            with self.subTest(org_slug):
                # Get token for organizations
                response = self.client.post(
                    reverse("radius:user_auth_token", args=[org_slug]),
                    {"username": "tester", "password": "tester"},
                )
                self.assertEqual(response.status_code, 200)
                # Check authorization accepts for both organizations
                response = self.client.post(
                    reverse("radius:authorize"),
                    {"username": "tester", "password": "tester"},
                )
                self.assertEqual(response.status_code, 200)
        api_views.renew_required = True

    def test_user_auth_token_400_credentials(self):
        url = self._get_url()
        r = self.client.post(url, {"username": "tester", "password": "tester"})
        self.assertEqual(r.status_code, 400)
        self.assertIn(
            "credentials entered are not valid", r.json()["non_field_errors"][0]
        )

    @capture_any_output()
    def test_user_auth_token_different_organization(self):
        self._get_org_user()
        org2 = self._create_org(name="org2")
        OrganizationRadiusSettings.objects.create(organization=org2)
        url = reverse("radius:user_auth_token", args=[org2.slug])

        with self.subTest("OrganziationUser present"):
            response = self.client.post(
                url, {"username": "tester", "password": "tester"}
            )
            self.assertEqual(response.status_code, 200)
            self.assertEqual(response.data["key"], Token.objects.first().key)
            self.assertEqual(
                response.data["radius_user_token"],
                RadiusToken.objects.first().key,
            )
            self.assertEqual(OrganizationUser.objects.count(), 2)
            org_user = OrganizationUser.objects.first()
            self.assertEqual(org_user.organization, org2)

        with self.subTest("No OrganizationUser present"):
            OrganizationUser.objects.all().delete()
            response = self.client.post(
                url, {"username": "tester", "password": "tester"}
            )
            self.assertEqual(response.status_code, 200)
            self.assertEqual(OrganizationUser.objects.count(), 1)
            org_user = OrganizationUser.objects.first()
            self.assertEqual(org_user.organization, org2)

        with self.subTest("New OrganizationUser validation"):
            with mock.patch.object(User, "is_member", return_value=False):
                response = self.client.post(
                    url, {"username": "tester", "password": "tester"}
                )
                self.assertEqual(response.status_code, 200)
                self.assertEqual(
                    OrganizationUser.objects.filter(
                        user__username="tester", organization=org2
                    ).count(),
                    1,
                )
                self.assertEqual(
                    RegisteredUser.objects.filter(
                        user__username="tester", organization=org2
                    ).count(),
                    1,
                )

    @capture_any_output()
    def test_user_auth_token_different_organization_registration_settings(self):
        def _assert_registration_disabled():
            response = self.client.post(
                url, {"username": "tester", "password": "tester"}
            )
            self.assertEqual(response.status_code, 403)
            self.assertEqual(
                response.data["detail"],
                f"{org2} does not allow self registration of new accounts.",
            )
            self.assertEqual(org2_user_query.count(), 0)

        def _assert_registration_enabled():
            response = self.client.post(
                url, {"username": "tester", "password": "tester"}
            )
            self.assertEqual(response.status_code, 200)
            self.assertEqual(org2_user_query.count(), 1)

        org1_user = self._get_org_user()
        org2 = self._create_org(name="org2")
        org2_user_query = OrganizationUser.objects.filter(
            organization=org2, user=org1_user.user
        )
        rad_setting = OrganizationRadiusSettings.objects.create(
            organization=org2, registration_enabled=None
        )
        url = reverse("radius:user_auth_token", args=[org2.slug])

        with self.subTest("Global disabled and organization None"):
            with (
                mock.patch.object(app_settings, "REGISTRATION_API_ENABLED", False),
                mock.patch.object(
                    # The fallback value is set on project startup, hence
                    # it also requires mocking.
                    OrganizationRadiusSettings._meta.get_field("registration_enabled"),
                    "fallback",
                    False,
                ),
            ):
                _assert_registration_disabled()

        with self.subTest("Global enabled and organization None"):
            _assert_registration_enabled()

        org2_user_query.delete()

        with self.subTest("Organization disabled"):
            rad_setting.registration_enabled = False
            rad_setting.full_clean()
            rad_setting.save()
            _assert_registration_disabled()

        with self.subTest("Global enabled and organization None"):
            rad_setting.registration_enabled = True
            rad_setting.full_clean()
            rad_setting.save()
            _assert_registration_enabled()

    @capture_any_output()
    def test_unverified_registered_user_different_organization(self):
        user_cred = {"username": "tester", "password": "tester"}
        user = self._create_user(**user_cred)
        self._create_org_user(user=user, organization=self.default_org)
        org2 = self._create_org(name="org2")
        rad_settings = OrganizationRadiusSettings.objects.create(
            organization=org2, needs_identity_verification=True
        )
        url = reverse("radius:user_auth_token", args=[org2.slug])

        with self.subTest("Test RegisteredUser object does not exist"):
            response = self.client.post(url, user_cred)
            self.assertEqual(response.status_code, 401)
            self.assertEqual(
                OrganizationUser.objects.filter(user=user, organization=org2).count(),
                1,
            )
            self.assertEqual(
                RegisteredUser.objects.filter(user=user, organization=org2).count(),
                1,
            )

        registered_user = RegisteredUser.objects.get(user=user, organization=org2)
        with self.subTest("Test new RegisteredUser has pending_verification method"):
            self.assertEqual(registered_user.method, "pending_verification")

        with self.subTest("Test unverified user with pending_verification method"):
            response = self.client.post(url, user_cred)
            self.assertEqual(response.status_code, 401)

        with self.subTest("Test verified user with pending_verification method"):
            registered_user.is_verified = True
            registered_user.save()
            response = self.client.post(url, user_cred)
            self.assertEqual(response.status_code, 401)

        with self.subTest("Test verified user with mobile registration method"):
            registered_user.method = "mobile_phone"
            registered_user.save()
            response = self.client.post(url, user_cred)
            self.assertEqual(response.status_code, 200)
            self.assertIn("key", response.data)

        OrganizationUser.objects.filter(organization=org2, user=user).delete()
        RegisteredUser.objects.filter(user=user).update(is_verified=False)
        with self.subTest(
            "Test unverified user organization does not need identity verification"
        ):
            rad_settings.needs_identity_verification = False
            rad_settings.save()

            response = self.client.post(url, user_cred)
            self.assertEqual(response.status_code, 200)
            self.assertIn("key", response.data)

    def test_user_auth_token_404(self):
        url = reverse(
            "radius:user_auth_token", args=["00000000-0000-0000-0000-000000000000"]
        )
        r = self.client.post(url, {"username": "tester", "password": "tester"})
        self.assertEqual(r.status_code, 404)

    @freeze_time(_TEST_DATE)
    def test_user_auth_updates_last_login(self):
        admin = self._get_admin()
        login_payload = {"username": "admin", "password": "tester"}
        login_url = reverse("radius:user_auth_token", args=[self.default_org.slug])
        self.assertEqual(admin.last_login, None)
        response = self.client.post(login_url, data=login_payload)
        self.assertEqual(response.status_code, 200)
        admin.refresh_from_db()
        self.assertIsNotNone(admin.last_login)
        self.assertEqual(localtime(admin.last_login).isoformat(), _TEST_DATE)

    def test_user_auth_token_inactive_user(self):
        url = self._get_url()
        organization_user = self._get_org_user()
        organization_user.user.is_active = False
        organization_user.user.save()
        response = self.client.post(url, {"username": "tester", "password": "tester"})
        self.assertEqual(response.status_code, 401)
        self.assertFalse(response.data["is_active"])

    @mock.patch("openwisp_users.settings.USER_PASSWORD_EXPIRATION", 30)
    def test_user_auth_token_password_expired(self):
        user = self._get_org_user().user
        self._backdate_password(user, days=60)
        self.assertEqual(user.has_password_expired(), True)
        response = self._user_auth_token_helper("tester")
        self.assertEqual(response.data["password_expired"], True)
        user.refresh_from_db()
        self.assertEqual(user.password_based_token, True)
        self.assertEqual(RadiusToken.objects.get(user=user).password_based, True)

    @mock.patch("openwisp_users.settings.USER_PASSWORD_EXPIRATION", 30)
    def test_password_expired_reported_for_password_login(self):
        user = self._get_org_user().user
        self._backdate_password(user, days=60)
        self.assertEqual(user.has_password_expired(), True)
        request = RequestFactory().get(self._get_url())
        request.session = SessionStore()
        data = RadiusUserSerializer(user, context={"request": request}).data
        self.assertEqual(data["password_expired"], True)


class TestApiUserTokenTransactions(ApiTokenMixin, BaseTransactionTestCase):
    @capture_any_output()
    def test_user_auth_token_integrity_error_fallback(self):
        org_user = self._get_org_user()
        org2 = self._create_org(name="org2")
        OrganizationRadiusSettings.objects.create(
            organization=org2, needs_identity_verification=False
        )
        url = reverse("radius:user_auth_token", args=[org2.slug])

        original_get = OrganizationUser.objects.get
        original_save = OrganizationUser.save
        membership_lookups = 0
        membership_saves = 0

        def get_membership_after_concurrent_insert(*args, **kwargs):
            nonlocal membership_lookups
            membership_lookups += 1
            if membership_lookups == 1:
                raise OrganizationUser.DoesNotExist
            # Simulate a concurrent insert after the failed savepoint rolls back.
            original_save(OrganizationUser(user=org_user.user, organization=org2))
            return original_get(*args, **kwargs)

        def fail_first_membership_save(instance, *args, **kwargs):
            nonlocal membership_saves
            membership_saves += 1
            if membership_saves == 1:
                raise IntegrityError
            return original_save(instance, *args, **kwargs)

        with (
            mock.patch.object(
                OrganizationUser.objects,
                "get",
                side_effect=get_membership_after_concurrent_insert,
            ),
            mock.patch.object(
                OrganizationUser,
                "save",
                autospec=True,
                side_effect=fail_first_membership_save,
            ),
        ):
            response = self.client.post(
                url, {"username": org_user.user.username, "password": "tester"}
            )
        self.assertEqual(response.status_code, 200)
        self.assertIn("key", response.data)
        self.assertEqual(
            OrganizationUser.objects.filter(
                user=org_user.user, organization=org2
            ).count(),
            1,
        )
        self.assertEqual(
            RegisteredUser.objects.filter(
                user=org_user.user, organization=org2
            ).count(),
            1,
        )

    @capture_any_output()
    def test_user_auth_token_recovers_from_concurrent_membership_validation(self):
        org_user = self._get_org_user()
        org2 = self._create_org(name="org2")
        OrganizationRadiusSettings.objects.create(
            organization=org2, needs_identity_verification=False
        )
        url = reverse("radius:user_auth_token", args=[org2.slug])

        def add_membership_then_raise_validation_error(instance, *args, **kwargs):
            OrganizationUser.objects.create(user=org_user.user, organization=org2)
            raise ValidationError(
                {"__all__": [ValidationError("duplicate", code="unique_together")]}
            )

        with mock.patch.object(
            OrganizationUser,
            "full_clean",
            autospec=True,
            side_effect=add_membership_then_raise_validation_error,
        ):
            response = self.client.post(
                url, {"username": org_user.user.username, "password": "tester"}
            )

        self.assertEqual(response.status_code, status.HTTP_200_OK)
        self.assertEqual(
            OrganizationUser.objects.filter(
                user=org_user.user, organization=org2
            ).count(),
            1,
        )
        self.assertEqual(
            RegisteredUser.objects.filter(
                user=org_user.user, organization=org2
            ).count(),
            1,
        )

    @capture_any_output()
    def test_user_auth_token_preserves_membership_validation_errors(self):
        org_user = self._get_org_user()
        invalid_org = self._create_org(name="invalid-membership")
        OrganizationRadiusSettings.objects.create(
            organization=invalid_org, needs_identity_verification=False
        )
        invalid_error = ValidationError(
            {"__all__": [ValidationError("invalid membership", code="invalid")]}
        )

        with self.subTest(name="non-duplicate validation error"):
            with mock.patch.object(
                OrganizationUser,
                "full_clean",
                autospec=True,
                side_effect=invalid_error,
            ):
                response = self.client.post(
                    reverse("radius:user_auth_token", args=[invalid_org.slug]),
                    {"username": org_user.user.username, "password": "tester"},
                )

            self.assertEqual(response.status_code, status.HTTP_400_BAD_REQUEST)
            self.assertEqual(response.data["non_field_errors"], ["invalid membership"])

        missing_org = self._create_org(name="missing-membership")
        OrganizationRadiusSettings.objects.create(
            organization=missing_org, needs_identity_verification=False
        )
        duplicate_error = ValidationError(
            {"__all__": [ValidationError("duplicate", code="unique_together")]}
        )

        with self.subTest(name="duplicate validation without a persisted membership"):
            with (
                mock.patch.object(
                    OrganizationUser,
                    "full_clean",
                    autospec=True,
                    side_effect=duplicate_error,
                ),
                mock.patch.object(
                    OrganizationUser.objects,
                    "get",
                    side_effect=OrganizationUser.DoesNotExist,
                ),
            ):
                response = self.client.post(
                    reverse("radius:user_auth_token", args=[missing_org.slug]),
                    {"username": org_user.user.username, "password": "tester"},
                )

            self.assertEqual(response.status_code, status.HTTP_400_BAD_REQUEST)
            self.assertEqual(response.data["non_field_errors"], ["duplicate"])

        field_error_org = self._create_org(name="field-error-membership")
        OrganizationRadiusSettings.objects.create(
            organization=field_error_org, needs_identity_verification=False
        )
        field_error = ValidationError({"user": ["invalid membership user"]})

        with self.subTest(name="field-keyed validation error"):
            with mock.patch.object(
                OrganizationUser,
                "full_clean",
                autospec=True,
                side_effect=field_error,
            ):
                response = self.client.post(
                    reverse("radius:user_auth_token", args=[field_error_org.slug]),
                    {"username": org_user.user.username, "password": "tester"},
                )

            self.assertEqual(response.status_code, status.HTTP_400_BAD_REQUEST)
            self.assertEqual(response.data["user"], ["invalid membership user"])

        mixed_error_org = self._create_org(name="mixed-error-membership")
        OrganizationRadiusSettings.objects.create(
            organization=mixed_error_org, needs_identity_verification=False
        )
        mixed_error = ValidationError(
            {
                "user": ["invalid membership user"],
                "__all__": ["membership could not be created"],
            }
        )

        with self.subTest(name="field-keyed and non-field validation errors"):
            with mock.patch.object(
                OrganizationUser,
                "full_clean",
                autospec=True,
                side_effect=mixed_error,
            ):
                response = self.client.post(
                    reverse("radius:user_auth_token", args=[mixed_error_org.slug]),
                    {"username": org_user.user.username, "password": "tester"},
                )

            self.assertEqual(response.status_code, status.HTTP_400_BAD_REQUEST)
            self.assertEqual(response.data["user"], ["invalid membership user"])
            self.assertEqual(
                response.data["non_field_errors"],
                ["membership could not be created"],
            )

    def test_get_or_create_radius_token_rejects_disabled_organization(self):
        user = self._get_org_user().user
        disabled_org = self._create_org(name="disabled", slug="disabled")
        disabled_org.is_active = False
        disabled_org.save()

        with self.assertRaises(PermissionDenied):
            api_views.RadiusTokenMixin().get_or_create_radius_token(
                user=user, organization=disabled_org
            )

        self.assertEqual(RadiusToken.objects.filter(user=user).exists(), False)

    def test_validate_membership_returns_error_for_disabled_organization(self):
        user = self._get_org_user().user
        disabled_org = self._create_org(
            name="disabled", slug="disabled", is_active=False
        )
        OrganizationRadiusSettings.objects.create(
            organization=disabled_org, registration_enabled=True
        )
        view = api_views.ObtainAuthTokenView()
        view.organization = disabled_org

        with self.assertRaises(DRFValidationError) as error:
            view.validate_membership(user)

        self.assertEqual(
            error.exception.detail["non_field_errors"],
            ["Cannot add users to a disabled organization."],
        )

    @mock.patch("openwisp_radius.tasks.disconnect_organization_sessions.delay")
    def test_user_auth_token_disabled_org_403(self, mocked_disconnect):
        # DispatchOrgMixin.get_permissions() rejects the request before
        # post() ever runs get_or_create_radius_token(), so no
        # token/membership side effects happen for a disabled
        # organization's slug.
        user = self._get_org_user().user
        disabled_org = self._create_org(name="disabled", slug="disabled")
        disabled_org.is_active = False
        disabled_org.save()
        response = self.client.post(
            reverse("radius:user_auth_token", args=[disabled_org.slug]),
            {"username": "tester", "password": "tester"},
        )
        self.assertEqual(response.status_code, 403)
        self.assertEqual(RadiusToken.objects.count(), 0)
        self.assertEqual(Token.objects.count(), 0)
        mocked_disconnect.assert_called_once_with(organization_id=str(disabled_org.pk))
        self.assertEqual(
            OrganizationUser.objects.filter(
                user=user, organization=disabled_org
            ).count(),
            0,
        )
        self.assertEqual(
            RegisteredUser.objects.filter(user=user, organization=disabled_org).count(),
            0,
        )


class TestApiValidateToken(ApiTokenMixin, BaseTestCase):
    def _get_url(self):
        return reverse("radius:validate_auth_token", args=[self.default_org.slug])

    def _test_validate_auth_token_helper(self, user):
        url = self._get_url()
        token = Token.objects.create(user=user)
        # empty payload
        response = self.client.post(url)
        self.assertEqual(response.status_code, 401)
        self.assertEqual(response.data["response_code"], "BLANK_OR_INVALID_TOKEN")
        # invalid token
        payload = dict(token="some-random-string")
        response = self.client.post(url, payload)
        self.assertEqual(response.status_code, 401)
        self.assertEqual(response.data["response_code"], "BLANK_OR_INVALID_TOKEN")
        # valid token
        payload = dict(token=token.key)
        with self.assertNumQueries(17):
            response = self.client.post(url, payload)
        self.assertEqual(response.status_code, 200)
        self.assertEqual(
            response.data["response_code"], "AUTH_TOKEN_VALIDATION_SUCCESSFUL"
        )
        self.assertEqual(response.data["auth_token"], token.key)
        self.assertEqual(
            response.data["radius_user_token"],
            RadiusToken.objects.first().key,
        )
        user = token.user
        self.assertEqual(user, RadiusToken.objects.first().user)
        self.assertEqual(
            response.data["username"],
            user.username,
        )
        self.assertEqual(
            response.data["is_active"],
            user.is_active,
        )
        if user.is_active:
            phone_number = user.phone_number
        else:
            phone_number = PhoneToken.objects.filter(user=user).first().phone_number

        if phone_number:
            phone_number = str(phone_number)

        self.assertEqual(
            response.data["phone_number"],
            phone_number,
        )
        self.assertEqual(
            response.data["email"],
            user.email,
        )
        self.assertIn("is_verified", response.data)
        self.assertIn("method", response.data)
        self.assertIn("radius_user_token", response.data)
        return response

    def test_validate_auth_token_with_active_user(self):
        user = self._get_user_with_org()
        self._test_validate_auth_token_helper(user)

    def test_user_language_preference_stored(self):
        user = self._get_user()
        token = Token.objects.create(user=user)
        self.assertEqual(user.language, "en-gb")
        self.client.post(
            self._get_url(),
            dict(token=token.key),
            HTTP_ACCEPT_LANGUAGE="ru",
        )
        user.refresh_from_db()
        self.assertEqual(user.language, "ru")

    def test_validate_auth_token_phone_number_null(self):
        user = self._get_user_with_org()
        user.phone_number = None
        user.save()
        self._test_validate_auth_token_helper(user)

    @capture_any_output()
    def test_validate_auth_token_with_inactive_user(self):
        user = self._get_user_with_org()
        user.is_active = False
        user.save()
        user.refresh_from_db()
        phone_token = PhoneToken(
            user=user,
            organization=self.default_org,
            ip="127.0.0.1",
            phone_number="+237675578296",
        )
        phone_token.full_clean()
        phone_token.save()
        self._test_validate_auth_token_helper(user)

    @freeze_time(_TEST_DATE)
    def test_user_auth_updates_last_login(self):
        admin = self._get_admin()
        token = Token.objects.create(user=admin)
        payload = dict(token=token.key)
        self.assertEqual(admin.last_login, None)
        response = self.client.post(self._get_url(), payload)
        self.assertEqual(response.status_code, 200)
        admin.refresh_from_db()
        self.assertIsNotNone(admin.last_login)
        self.assertEqual(localtime(admin.last_login).isoformat(), _TEST_DATE)

    @mock.patch("openwisp_users.settings.USER_PASSWORD_EXPIRATION", 30)
    def test_validate_auth_token_password_expired(self):
        user = self._get_org_user().user
        self._backdate_password(user, days=60)
        response = self._test_validate_auth_token_helper(user)
        self.assertEqual(response.data["password_expired"], True)

        # A user who registered with a password (so it has a usable,
        # expirable one) and also logs in via a linked social account must
        # not be told to reset it: this endpoint has no session of its own
        # to read the token's provenance from, so it must come from the user.
        SocialAccount.objects.create(
            user=user, provider="facebook", uid="12345", extra_data="{}"
        )
        self.client.force_login(user)
        session = self.client.session
        session[SESSION_KEY] = False
        session.save()
        with mock.patch(
            "openwisp_radius.settings.SOCIAL_REGISTRATION_ENABLED", True
        ), mock.patch.object(
            OrganizationRadiusSettings._meta.get_field("social_registration_enabled"),
            "fallback",
            True,
        ):
            redirect_response = self.client.get(
                reverse("radius:redirect_cp", args=[self.default_org.slug]),
                {"cp": "http://wifi.openwisp.org/cp"},
            )
        self.assertEqual(redirect_response.status_code, 302)
        user.refresh_from_db()
        self.assertEqual(user.password_based_token, False)
        token = Token.objects.filter(user=user).first()
        response = self.client.post(self._get_url(), {"token": token.key})
        self.assertEqual(response.data["password_expired"], False)

    @capture_any_output()
    @mock.patch("openwisp_radius.utils.SmsMessage.send")
    def test_multi_org_phone_verification_flow(self, *args):
        org_a = self.default_org
        org_a.radius_settings.sms_verification = True
        org_a.radius_settings.sms_sender = "+595972157632"
        org_a.radius_settings.full_clean()
        org_a.radius_settings.save()

        org_b = self._create_org(name="OrgB", slug="orgb")
        OrganizationRadiusSettings.objects.create(
            organization=org_b,
            sms_verification=True,
            needs_identity_verification=True,
            sms_sender="+595972157633",
        )

        with self.subTest("Register with OrgA"):
            url = reverse("radius:rest_register", args=[org_a.slug])
            response = self.client.post(
                url,
                {
                    "username": "multiorguser",
                    "email": "multiorg@test.org",
                    "password1": "tester",
                    "password2": "tester",
                    "phone_number": "+393664255801",
                    "method": "mobile_phone",
                },
            )
            self.assertEqual(response.status_code, 201)
            user = User.objects.get(email="multiorg@test.org")
            self.assertEqual(
                RegisteredUser.objects.filter(user=user, organization=org_a).count(),
                1,
            )
            self.assertEqual(
                RegisteredUser.objects.get(user=user, organization=org_a).is_verified,
                False,
            )

        with self.subTest("Complete phone verification for OrgA"):
            user_token = Token.objects.get(user=user)
            phone_token = PhoneToken.objects.create(
                user=user,
                organization=org_a,
                ip="127.0.0.1",
                phone_number="+393664255801",
            )
            url = reverse("radius:phone_token_validate", args=[org_a.slug])
            response = self.client.post(
                url,
                {"code": phone_token.token},
                content_type="application/json",
                HTTP_AUTHORIZATION=f"Bearer {user_token.key}",
            )
            self.assertEqual(response.status_code, 200)
            self.assertEqual(
                RegisteredUser.objects.get(user=user, organization=org_a).is_verified,
                True,
            )
            # Ensure that the user is not registered for OrgB yet
            self.assertEqual(
                RegisteredUser.objects.filter(user=user, organization=org_b).count(),
                0,
            )

        with self.subTest("Login to OrgB creates OrganizationUser and RegisteredUser"):
            url = reverse("radius:user_auth_token", args=[org_b.slug])
            response = self.client.post(
                url, {"username": "multiorguser", "password": "tester"}
            )
            self.assertEqual(response.status_code, 401)
            self.assertEqual(response.data.get("is_verified"), False)
            self.assertEqual(
                OrganizationUser.objects.filter(user=user, organization=org_b).count(),
                1,
            )
            self.assertEqual(
                RegisteredUser.objects.filter(user=user, organization=org_b).count(),
                1,
            )
            self.assertEqual(
                RegisteredUser.objects.get(user=user, organization=org_b).is_verified,
                False,
            )

        with self.subTest("Update the registration method for OrgB to mobile_phone"):
            url = reverse(
                "radius:update_registered_user_registration_method", args=[org_b.slug]
            )
            response = self.client.post(
                url,
                {"method": "mobile_phone"},
                content_type="application/json",
                HTTP_AUTHORIZATION=f"Bearer {user_token.key}",
            )
            self.assertEqual(response.status_code, 200)
            self.assertEqual(
                RegisteredUser.objects.get(user=user, organization=org_b).method,
                "mobile_phone",
            )

        with self.subTest("Complete phone verification for OrgB"):
            user_token = Token.objects.get(user=user)
            phone_token = PhoneToken.objects.create(
                user=user,
                organization=org_b,
                ip="127.0.0.1",
                phone_number="+393664255802",
            )
            url = reverse("radius:phone_token_validate", args=[org_b.slug])
            response = self.client.post(
                url,
                {"code": phone_token.token},
                content_type="application/json",
                HTTP_AUTHORIZATION=f"Bearer {user_token.key}",
            )
            self.assertEqual(response.status_code, 200)
            self.assertEqual(
                RegisteredUser.objects.get(user=user, organization=org_b).is_verified,
                True,
            )

        with self.subTest("User can now login to OrgB"):
            url = reverse("radius:user_auth_token", args=[org_b.slug])
            response = self.client.post(
                url, {"username": "multiorguser", "password": "tester"}
            )
            self.assertEqual(
                response.status_code,
                200,
                f"Login failed: {response.status_code} - {response.data}",
            )
            self.assertEqual(response.data["is_verified"], True)
            self.assertEqual(response.data["method"], "mobile_phone")
