import json
import logging
import uuid
from datetime import timedelta
from unittest import mock

import swapper
from celery.exceptions import OperationalError
from dateutil import parser
from django.contrib.auth import get_user_model
from django.core.cache import cache
from django.core.exceptions import ValidationError
from django.db import IntegrityError
from django.urls import reverse
from django.utils.crypto import get_random_string
from django.utils.timezone import now
from freezegun import freeze_time

from openwisp_utils.tests import capture_any_output, capture_stderr, catch_signal

from ... import registration
from ... import settings as app_settings
from ...counters.exceptions import MaxQuotaReached, SkipCheck
from ...signals import radius_accounting_success
from ...utils import load_model
from ...utils import logger as utils_logger
from ..mixins import ApiTokenMixin, BaseTestCase, BaseTransactionTestCase

User = get_user_model()
RadiusToken = load_model("RadiusToken")
RadiusAccounting = load_model("RadiusAccounting")
RadiusPostAuth = load_model("RadiusPostAuth")
RadiusGroupReply = load_model("RadiusGroupReply")
RadiusGroupCheck = load_model("RadiusGroupCheck")
RadiusGroup = load_model("RadiusGroup")
RegisteredUser = load_model("RegisteredUser")
OrganizationRadiusSettings = load_model("OrganizationRadiusSettings")
Organization = swapper.load_model("openwisp_users", "Organization")
OrganizationUser = swapper.load_model("openwisp_users", "OrganizationUser")

START_DATE = "2019-04-20T22:14:09+01:00"
_AUTH_TYPE_ACCEPT_RESPONSE = {
    "control:Auth-Type": "Accept",
    "CoovaChilli-Max-Total-Octets": 3000000000,
    "Session-Timeout": 10800,
}
_AUTH_TYPE_REJECT_RESPONSE = {"control:Auth-Type": "Reject"}
_BASE_COUNTER_CHECK = "openwisp_radius.counters.base.BaseCounter.check"


class AcctMixin(object):
    _acct_url = reverse("radius:accounting")
    _acct_initial_data = {
        "unique_id": "75058e50",
        "session_id": "35000006",
        "nas_ip_address": "172.16.64.91",
        "session_time": 0,
        "input_octets": 0,
        "output_octets": 0,
    }
    _acct_post_data = {
        "username": "admin",
        "realm": "",
        "nas_port_id": "1",
        "nas_port_type": "Async",
        "session_time": "261",
        "authentication": "RADIUS",
        "input_octets": "1111909",
        "output_octets": "1511074444",
        "called_station_id": "00-27-22-F3-FA-F1:hostname",
        "calling_station_id": "5c:7d:c1:72:a7:3b",
        "terminate_cause": "User_Request",
        "service_type": "Login-User",
        "framed_protocol": "test",
        "framed_ip_address": "127.0.0.1",
        "framed_ipv6_address": "::1",
        "framed_ipv6_prefix": "0::/64",
        "framed_interface_id": "0000:0000:0000:0001",
        "delegated_ipv6_prefix": "0::/64",
    }

    @property
    def acct_post_data(self):
        """returns a copy of self._acct_data"""
        data = self._acct_initial_data.copy()
        data.update(self._acct_post_data.copy())
        return data

    def setUp(self):
        cache.clear()
        super().setUp()

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        logging.disable(logging.WARNING)

    @classmethod
    def tearDownClass(cls):
        super().tearDownClass()
        logging.disable(logging.NOTSET)


class TestFreeradiusApi(AcctMixin, ApiTokenMixin, BaseTestCase):
    _test_email = "test@openwisp.org"

    def test_invalid_token(self):
        self._get_org_user()
        auth_header = self.auth_header.replace(" ", "")  # removes spaces in token
        response = self._authorize_user(auth_header=auth_header)
        self.assertEqual(response.status_code, 400)

    def test_disabled_user_login(self):
        user = self._create_user(
            **{
                "username": "barbar",
                "email": "barbar@email.com",
                "password": "molly",
                "is_active": False,
            }
        )
        self._create_org_user(**{"user": user})
        response = self._authorize_user(
            username="barbar", password="molly", auth_header=self.auth_header
        )
        self.assertEqual(response.status_code, 200)
        self.assertIsNone(response.data)

    @capture_any_output()
    def test_authorize_no_token_403(self):
        self._get_org_user()
        response = self._authorize_user()
        self.assertEqual(response.status_code, 403)
        self.assertEqual(
            response.data["detail"],
            (
                "Radius token does not exist. Obtain a new radius token or provide "
                "the organization UUID and API token."
            ),
        )

    @capture_any_output()
    def test_authorize_no_username_403(self):
        self._get_org_user()
        self._login_and_obtain_auth_token()
        response = self.client.get(reverse("radius:authorize"))
        self.assertEqual(response.status_code, 403)
        self.assertEqual(response.data["detail"], "username field is required.")

    def _test_authorize_without_auth_helper(self, username, password):
        r = self._authorize_user(username=username, password=password)
        self.assertEqual(r.status_code, 200)
        self.assertEqual(r.data, _AUTH_TYPE_ACCEPT_RESPONSE)

    @mock.patch("openwisp_users.settings.USER_PASSWORD_EXPIRATION", 30)
    def test_authorize_password_expired(self):
        org_user = self._get_org_user()
        self._backdate_password(org_user.user, 60)
        response = self._authorize_user(auth_header=self.auth_header)
        self.assertNotEqual(response.data, _AUTH_TYPE_ACCEPT_RESPONSE)
        self.assertEqual(response.data, None)

    @mock.patch("openwisp_users.settings.USER_PASSWORD_EXPIRATION", 30)
    def test_authorize_password_expired_with_saml_login(self):
        # A SAML (or any SSO) login must not resurrect an expired local
        # password: the local password and the radius token are distinct
        # credentials, each subject to its own expiration rule.
        org_user = self._get_org_user()
        user = org_user.user
        RegisteredUser.objects.update_or_create(
            user=user,
            organization=self._get_org(),
            defaults={"method": "saml", "is_verified": True},
        )
        self._backdate_password(user, 60)
        radius_token = RadiusToken.objects.create(
            user=user,
            organization=self._get_org(),
            can_auth=True,
            password_based=False,
        )
        self.assertEqual(user.has_password_expired(), True)

        with self.subTest("expired local password is rejected"):
            response = self._authorize_user(auth_header=self.auth_header)
            self.assertEqual(response.status_code, 200)
            self.assertEqual(response.data, None)

        with self.subTest("radius token issued after SSO login is accepted"):
            response = self._authorize_user(
                password=radius_token.key, auth_header=self.auth_header
            )
            self.assertEqual(response.status_code, 200)
            self.assertEqual(response.data, {"control:Auth-Type": "Accept"})

    @mock.patch("openwisp_users.settings.USER_PASSWORD_EXPIRATION", 30)
    def test_authorize_radius_token_after_password_login_expired(self):
        # A radius token issued after a *local password* login must keep
        # enforcing password expiration.
        org_user = self._get_org_user()
        user = org_user.user
        self._backdate_password(user, 60)
        radius_token = RadiusToken.objects.create(
            user=user,
            organization=self._get_org(),
            can_auth=True,
            password_based=True,
        )
        response = self._authorize_user(
            password=radius_token.key, auth_header=self.auth_header
        )
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.data, None)

    def test_authorize_failed(self):
        response = self._authorize_user(
            username="baldo", password="ugo", auth_header=self.auth_header
        )
        self.assertEqual(response.status_code, 200)
        self.assertIsNone(response.data)

    def test_authorize_fail_auth_details_incomplete(self):
        for querystring in [
            f"?token={self.default_org.radius_settings.token}",
            f"?uuid={str(self.default_org.pk)}",
        ]:
            with self.subTest(querystring):
                post_url = f"{reverse('radius:authorize')}{querystring}"
                response = self.client.post(
                    post_url, {"username": "tester", "password": "tester"}
                )
                self.assertEqual(response.status_code, 403)

    def test_authorize_wrong_password(self):
        self._get_org_user()
        response = self._authorize_user(password="wrong", auth_header=self.auth_header)
        self.assertEqual(response.status_code, 200)
        self.assertIsNone(response.data)

    def test_authorize_multiple_org_interaction(self):
        self._get_org_user()
        self._login_and_obtain_auth_token()
        org2 = self._create_org(name="org2", slug="org2")
        rad_settings = OrganizationRadiusSettings.objects.create(organization=org2)
        # authorize authenticating as org2
        auth_header = f"Bearer {org2.pk} {rad_settings.token}"
        response = self._authorize_user(auth_header=auth_header)
        self.assertIsNone(response.data)
        self.assertEqual(response.status_code, 200)

    def test_authorize_disabled_org_token_path(self):
        self._get_org_user()
        with self.captureOnCommitCallbacks(execute=True):
            self.default_org.is_active = False
            self.default_org.save()
        response = self._authorize_user(auth_header=self.auth_header)
        self.assertEqual(response.status_code, 200)
        self.assertIsNone(response.data)

    def test_authorize_disabled_org_radius_token_path(self):
        org_user = self._get_org_user()
        rad_token = self._login_and_obtain_auth_token()
        with self.captureOnCommitCallbacks(execute=True):
            self.default_org.is_active = False
            self.default_org.save()
        # organization_disabled_handler deletes the RadiusToken row itself
        # (not just the rt-{username} cache entry), so the credential no
        # longer resolves at all: authentication fails with NotAuthenticated,
        # which DRF demotes to 403 since FreeradiusApiAuthentication defines
        # no WWW-Authenticate header.
        response = self._authorize_user(password=rad_token)
        self.assertEqual(response.status_code, 403)
        self.assertEqual(
            RadiusToken.objects.filter(
                user=org_user.user, organization=self.default_org
            ).exists(),
            False,
        )

    def test_authorize_unverified_user(self):
        self._get_org_user()
        org_settings = OrganizationRadiusSettings.objects.get(
            organization=self._get_org()
        )
        org_settings.needs_identity_verification = True
        org_settings.save()
        response = self._authorize_user(auth_header=self.auth_header)
        self.assertEqual(response.status_code, 200)
        self.assertIsNone(response.data)

    def test_authorize_verified_user(self):
        org_user = self._get_org_user()
        user = org_user.user
        org_settings = OrganizationRadiusSettings.objects.get(
            organization=self._get_org()
        )
        org_settings.needs_identity_verification = True
        org_settings.save()

        with self.subTest("org-specific verified record passes authorization"):
            RegisteredUser.objects.create(
                user=user, organization=self._get_org(), is_verified=True
            )
            response = self._authorize_user(auth_header=self.auth_header)
            self.assertEqual(response.status_code, 200)
            self.assertEqual(response.data, {"control:Auth-Type": "Accept"})

        with self.subTest("other-organization record does not pass authorization"):
            RegisteredUser.objects.filter(user=user).delete()
            org2 = self._create_org(name="verified-org-2", slug="verified-org-2")
            self._create_org_user(organization=org2, user=user)
            RegisteredUser.objects.create(
                user=user, organization=org2, is_verified=True
            )
            response = self._authorize_user(auth_header=self.auth_header)
            self.assertEqual(response.status_code, 200)
            self.assertEqual(response.data, None)

    def test_multi_org_user_different_verification_states(self):
        org1 = self._get_org()
        org_settings = OrganizationRadiusSettings.objects.get(organization=org1)
        org_settings.needs_identity_verification = True
        org_settings.save()
        org2 = self._create_org(name="org2", slug="org2")
        org2_settings = OrganizationRadiusSettings.objects.get_or_create(
            organization=org2
        )[0]
        org2_settings.needs_identity_verification = True
        org2_settings.full_clean()
        org2_settings.save()
        user = self._get_user_with_org()
        self._create_org_user(organization=org2, user=user)
        RegisteredUser.objects.create(user=user, organization=org1, is_verified=True)
        auth_header_org1 = f"Bearer {org1.pk} {org1.radius_settings.token}"
        response = self._authorize_user(
            username=user.username, auth_header=auth_header_org1
        )
        self.assertEqual(response.data["control:Auth-Type"], "Accept")

        auth_header_org2 = f"Bearer {org2.pk} {org2.radius_settings.token}"
        response = self._authorize_user(
            username=user.username, auth_header=auth_header_org2
        )
        self.assertIsNone(response.data)

    def test_other_org_record_is_not_used_as_fallback(self):
        org1 = self._get_org()
        org2 = self._create_org(name="org2", slug="org2")
        org2_settings = OrganizationRadiusSettings.objects.get_or_create(
            organization=org2
        )[0]
        org2_settings.needs_identity_verification = True
        org2_settings.full_clean()
        org2_settings.save()
        user = self._get_user_with_org()
        self._create_org_user(organization=org2, user=user)
        RegisteredUser.objects.create(user=user, organization=org2, is_verified=True)
        org_settings = OrganizationRadiusSettings.objects.get(organization=org1)
        org_settings.needs_identity_verification = True
        org_settings.save()

        auth_header_org1 = f"Bearer {org1.pk} {org1.radius_settings.token}"
        response = self._authorize_user(
            username=user.username, auth_header=auth_header_org1
        )
        self.assertEqual(response.data, None)

        auth_header_org2 = f"Bearer {org2.pk} {org2.radius_settings.token}"
        response = self._authorize_user(
            username=user.username, auth_header=auth_header_org2
        )
        self.assertEqual(response.data["control:Auth-Type"], "Accept")

    def test_other_org_verified_with_org_unverified(self):
        """
        A user with a verified record in another org should not be
        authorized for an org where they have an org-specific unverified record.
        """
        org = self._get_org()
        org_settings = OrganizationRadiusSettings.objects.get(organization=org)
        org_settings.needs_identity_verification = True
        org_settings.save()
        user = self._get_user_with_org()
        org2 = self._create_org(name="org2-priority", slug="org2-priority")
        self._create_org_user(organization=org2, user=user)
        RegisteredUser.objects.create(user=user, organization=org, is_verified=False)
        RegisteredUser.objects.create(user=user, organization=org2, is_verified=True)
        auth_header = f"Bearer {org.pk} {org.radius_settings.token}"
        response = self._authorize_user(username=user.username, auth_header=auth_header)
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.data, None)

    @mock.patch.object(registration, "AUTHORIZE_UNVERIFIED", ["mobile_phone"])
    def test_other_org_special_method_with_org_unverified_not_authorized(self):
        """
        When AUTHORIZE_UNVERIFIED is set, the org-specific
        record still takes precedence. A user with org-specific unverified record
        using a non-special method should NOT be authorized even if they have a
        verified record in another organization with a special method.
        """
        org = self._get_org()
        org_settings = OrganizationRadiusSettings.objects.get(organization=org)
        org_settings.needs_identity_verification = True
        org_settings.save()
        user = self._get_user_with_org()
        org2 = self._create_org(name="org2-special", slug="org2-special")
        self._create_org_user(organization=org2, user=user)
        RegisteredUser.objects.create(
            user=user, organization=org, method="email", is_verified=False
        )
        RegisteredUser.objects.create(
            user=user, organization=org2, method="mobile_phone", is_verified=True
        )
        auth_header = f"Bearer {org.pk} {org.radius_settings.token}"
        response = self._authorize_user(username=user.username, auth_header=auth_header)
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.data, None)

    def test_authorize_radius_token_unverified_user(self):
        user = self._get_org_user()
        org_settings = OrganizationRadiusSettings.objects.get(
            organization=user.organization
        )
        org_settings.needs_identity_verification = True
        org_settings.save()
        response = self.client.post(
            reverse("radius:user_auth_token", args=[user.organization.slug]),
            data={"username": "tester", "password": "tester"},
        )
        self.assertEqual(response.status_code, 401)

    def test_postauth_accept_201(self):
        self.assertEqual(RadiusPostAuth.objects.all().count(), 0)
        params = self._get_postauth_params()
        response = self.client.post(
            reverse("radius:postauth"), params, HTTP_AUTHORIZATION=self.auth_header
        )
        params["password"] = ""
        self.assertEqual(RadiusPostAuth.objects.filter(**params).count(), 1)
        self.assertEqual(response.status_code, 201)
        self.assertIsNone(response.data)

    def test_postauth_disabled_org_still_creates_row(self):
        # PostAuth rows are append-only audit facts and are deliberately
        # not guarded, since they are the most useful diagnostic when an
        # operator asks why logins are failing after a disable.
        self.default_org.is_active = False
        self.default_org.save()
        self.assertEqual(RadiusPostAuth.objects.all().count(), 0)
        params = self._get_postauth_params()
        response = self.client.post(
            reverse("radius:postauth"), params, HTTP_AUTHORIZATION=self.auth_header
        )
        self.assertEqual(response.status_code, 201)
        self.assertEqual(RadiusPostAuth.objects.all().count(), 1)

    def test_postauth_radius_token_expired_201(self):
        self.assertEqual(RadiusPostAuth.objects.all().count(), 0)
        self.assertEqual(RadiusToken.objects.all().count(), 0)
        self._get_org_user()
        self._create_radius_token(can_auth=False)
        params = self._get_postauth_params(**{"username": "tester", "password": ""})
        response = self.client.post(reverse("radius:postauth"), params)
        self.assertEqual(RadiusToken.objects.all().count(), 1)
        self.assertEqual(RadiusPostAuth.objects.filter(**params).count(), 1)
        self.assertEqual(response.status_code, 201)
        self.assertIsNone(response.data)

    def test_postauth_radius_token_accept_201(self):
        self._get_org_user()
        self._login_and_obtain_auth_token()
        self.assertEqual(RadiusPostAuth.objects.all().count(), 0)
        params = self._get_postauth_params(
            **{"username": "tester", "password": "tester"}
        )
        response = self.client.post(reverse("radius:postauth"), params)
        params["password"] = ""
        self.assertEqual(RadiusPostAuth.objects.filter(**params).count(), 1)
        self.assertEqual(response.status_code, 201)
        self.assertIsNone(response.data)

    def test_postauth_accept_201_querystring(self):
        self.assertEqual(RadiusPostAuth.objects.all().count(), 0)
        params = self._get_postauth_params()
        post_url = f"{reverse('radius:postauth')}{self.token_querystring}"
        response = self.client.post(post_url, params)
        params["password"] = ""
        self.assertEqual(RadiusPostAuth.objects.filter(**params).count(), 1)
        self.assertEqual(response.status_code, 201)
        self.assertIsNone(response.data)

    def test_postauth_reject_201(self):
        self.assertEqual(RadiusPostAuth.objects.all().count(), 0)
        params = {"username": "molly", "password": "barba", "reply": "Access-Reject"}
        params = self._get_postauth_params(**params)
        response = self.client.post(
            reverse("radius:postauth"), params, HTTP_AUTHORIZATION=self.auth_header
        )
        self.assertEqual(response.status_code, 201)
        self.assertIsNone(response.data)
        self.assertEqual(
            RadiusPostAuth.objects.filter(username="molly", password="barba").count(),
            1,
        )

    def test_postauth_reject_201_empty_fields(self):
        params = {
            "reply": "Access-Reject",
            "called_station_id": "",
            "calling_station_id": "",
        }
        params = self._get_postauth_params(**params)
        response = self.client.post(
            reverse("radius:postauth"), params, HTTP_AUTHORIZATION=self.auth_header
        )
        self.assertEqual(RadiusPostAuth.objects.filter(**params).count(), 1)
        self.assertEqual(response.status_code, 201)
        self.assertIsNone(response.data)

    def test_postauth_400(self):
        response = self.client.post(
            reverse("radius:postauth"), {}, HTTP_AUTHORIZATION=self.auth_header
        )
        self.assertEqual(RadiusPostAuth.objects.all().count(), 0)
        self.assertEqual(response.status_code, 400)

    def test_postauth_station_id_max_length_253_exceed_400(self):
        params = {
            "called_station_id": "C0-4A-00-EE-D1-0D:" + "A" * 253,
            "calling_station_id": "00:26:b9:20:5f:10" + "A" * 253,
        }
        params = self._get_postauth_params(**params)
        response = self.client.post(
            reverse("radius:postauth"), params, HTTP_AUTHORIZATION=self.auth_header
        )
        self.assertEqual(response.status_code, 400)
        self.assertEqual(
            response.data["called_station_id"][0],
            "Ensure this field has no more than 253 characters.",
        )
        self.assertEqual(
            response.data["calling_station_id"][0],
            "Ensure this field has no more than 253 characters.",
        )

    @capture_any_output()
    def test_postauth_no_token_403(self):
        response = self.client.post(reverse("radius:postauth"), {"username": "tester"})
        self.assertEqual(response.status_code, 403)
        self.assertEqual(
            response.data["detail"],
            (
                "Radius token does not exist. Obtain a new radius token or provide "
                "the organization UUID and API token."
            ),
        )

    def test_postauth_long_password_access_reject(self):
        self.assertEqual(RadiusPostAuth.objects.all().count(), 0)
        params = self._get_postauth_params(
            **{"password": get_random_string(length=128), "reply": "Access-Reject"}
        )
        response = self.client.post(
            reverse("radius:postauth"), params, HTTP_AUTHORIZATION=self.auth_header
        )
        self.assertEqual(response.status_code, 201)
        self.assertIsNone(response.data)
        self.assertEqual(RadiusPostAuth.objects.count(), 1)
        pa = RadiusPostAuth.objects.first()
        with self.subTest("Ensure validation does not fail"):
            pa.full_clean()
        with self.subTest("Ensure max length is honored"):
            self.assertEqual(
                len(pa.password), RadiusPostAuth._meta.get_field("password").max_length
            )

    def test_postauth_long_password_access_accept(self):
        self.assertEqual(RadiusPostAuth.objects.all().count(), 0)
        params = self._get_postauth_params(
            **{"password": get_random_string(length=128), "reply": "Access-Accept"}
        )
        response = self.client.post(
            reverse("radius:postauth"), params, HTTP_AUTHORIZATION=self.auth_header
        )
        self.assertEqual(response.status_code, 201)
        self.assertIsNone(response.data)
        self.assertEqual(RadiusPostAuth.objects.count(), 1)
        pa = RadiusPostAuth.objects.first()
        with self.subTest("Ensure validation does not fail"):
            pa.full_clean()
        with self.subTest("Ensure password is not saved"):
            self.assertEqual(len(pa.password), 0)

    def post_json(self, data):
        """
        performs a post using application/json as content type
        emulating the exact behaviour of freeradius 3
        """
        return self.client.post(
            self._acct_url,
            data=json.dumps(data),
            HTTP_AUTHORIZATION=self.auth_header,
            content_type="application/json",
        )

    def _prep_start_acct_data(self):
        data = self.acct_post_data
        data["status_type"] = "Start"
        return self._get_accounting_params(**data)

    def assertAcctData(self, ra, data):
        """
        compares the values in data (dict)
        with the values of a RadiusAccounting instance
        to ensure they match
        """
        # we don't expect the organization field
        # because it will be inferred from the auth token
        self.assertNotIn("organization", data)
        # but we still want to ensure the
        # organization is filled correctly
        data["organization"] = self.default_org
        for key, _ in data.items():
            if key in ("status_type", "framed_ipv6_address"):
                continue
            ra_value = getattr(ra, key)
            data_value = data[key]
            _type = type(ra_value)
            if _type != type(data_value):
                data_value = _type(data_value)
            self.assertEqual(ra_value, data_value, msg=key)

    @capture_any_output()
    def test_accounting_no_token_403(self):
        response = self.client.post(self._acct_url, {"username": "tester"})
        self.assertEqual(response.status_code, 403)
        self.assertEqual(
            response.data["detail"],
            (
                "Radius token does not exist. Obtain a new radius token or provide "
                "the organization UUID and API token."
            ),
        )

    @freeze_time(START_DATE)
    @mock.patch("openwisp_radius.receivers.send_login_email.delay")
    def test_accounting_start_200(self, send_login_email):
        self.assertEqual(RadiusAccounting.objects.count(), 0)
        ra = self._create_radius_accounting(**self._acct_initial_data)
        data = self._prep_start_acct_data()
        with catch_signal(radius_accounting_success) as handler:
            response = self.post_json(data)
        handler.assert_called_once()
        view = handler.mock_calls[0].kwargs.get("view")
        self.assertTrue(hasattr(view, "request"))
        self.assertEqual(response.status_code, 200)
        self.assertIsNone(response.data)
        self.assertEqual(RadiusAccounting.objects.count(), 1)
        ra.refresh_from_db()
        self.assertAcctData(ra, data)

    @freeze_time(START_DATE)
    @capture_any_output()
    @mock.patch("openwisp_radius.receivers.send_login_email.delay")
    @mock.patch(
        "openwisp_radius.api.serializers.RadiusAccountingSerializer.save",
        side_effect=IntegrityError,
    )
    def test_accounting_start_integrity_error(self, save, send_login_email):
        data = self.acct_post_data
        data["status_type"] = "Start"
        data = self._get_accounting_params(**data)
        response = self.post_json(data)
        self.assertEqual(response.status_code, 200)
        self.assertIsNone(response.data)
        self.assertEqual(RadiusAccounting.objects.count(), 0)
        save.assert_called_once()
        send_login_email.assert_not_called()

    @mock.patch(
        "openwisp_radius.receivers.send_login_email.delay", side_effect=OperationalError
    )
    @mock.patch("openwisp_radius.receivers.logger")
    def test_celery_broker_unreachable(self, logger, *args):
        data = self._prep_start_acct_data()
        self.post_json(data)
        logger.warning.assert_called_with("Celery broker is unreachable")

    @mock.patch("openwisp_radius.receivers.send_login_email.delay")
    def test_accounting_start_radius_token_201(self, send_login_email):
        self._get_org_user()
        self._login_and_obtain_auth_token()
        data = self._prep_start_acct_data()
        data.update(username="tester")
        self.assertEqual(RadiusAccounting.objects.count(), 0)
        with catch_signal(radius_accounting_success) as handler:
            response = self.client.post(
                self._acct_url,
                data=json.dumps(data),
                content_type="application/json",
            )
        handler.assert_called_once()
        send_login_email.assert_called_once()
        self.assertEqual(response.status_code, 201)
        self.assertIsNone(response.data)
        self.assertEqual(RadiusAccounting.objects.count(), 1)

    @mock.patch("openwisp_radius.receivers.send_login_email.delay")
    def test_accounting_start_radius_token_201_ppp(self, send_login_email):
        self._get_org_user()
        self._login_and_obtain_auth_token()
        data = self._prep_start_acct_data()
        data.update(username="tester")
        # set `framed_protocol` to 'PPP'
        data.update(framed_protocol="PPP")
        self.assertEqual(RadiusAccounting.objects.count(), 0)
        with catch_signal(radius_accounting_success) as handler:
            response = self.client.post(
                self._acct_url,
                data=json.dumps(data),
                content_type="application/json",
            )
        # assert `send_email_on_new_accounting_handler` is called once
        handler.assert_called_once()
        # assert `send_login_email` is not called
        send_login_email.assert_not_called()
        self.assertIsNone(response.data)
        self.assertEqual(response.status_code, 201)
        self.assertEqual(RadiusAccounting.objects.count(), 1)

    def test_accounting_start_radius_token_expired_200(self):
        self._get_org_user()
        self._create_radius_token(can_auth=False)
        self._create_radius_accounting(**self._acct_initial_data)
        data = self._prep_start_acct_data()
        data.update(username="tester")
        response = self.client.post(
            self._acct_url,
            data=json.dumps(data),
            content_type="application/json",
        )
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.content, b"")

    @freeze_time(START_DATE)
    def test_accounting_start_200_querystring(self):
        self.assertEqual(RadiusAccounting.objects.count(), 0)
        ra = self._create_radius_accounting(**self._acct_initial_data)
        data = self._prep_start_acct_data()
        post_url = f"{self._acct_url}{self.token_querystring}"
        response = self.client.post(
            post_url, json.dumps(data), content_type="application/json"
        )
        self.assertEqual(response.status_code, 200)
        self.assertIsNone(response.data)
        self.assertEqual(RadiusAccounting.objects.count(), 1)
        ra.refresh_from_db()
        self.assertAcctData(ra, data)

    @freeze_time(START_DATE)
    @capture_any_output()
    def test_accounting_start_coova_chilli(self):
        self.assertEqual(RadiusAccounting.objects.count(), 0)
        data = {
            "status_type": "Start",
            "session_id": "5a4f59aa00000001",
            "unique_id": "d11a8069e261040d8b01b9135bdb8dc9",
            "username": "username",
            "realm": "",
            "nas_ip_address": "192.168.182.1",
            "nas_port_id": "1",
            "nas_port_type": "Wireless-802.11",
            "session_time": "",
            "authentication": "",
            "input_octets": "",
            "output_octets": "",
            "called_station_id": "C0-4A-00-EE-D1-0D",
            "calling_station_id": "A4-02-B9-D3-FD-29",
            "terminate_cause": "",
            "service_type": "",
            "framed_protocol": "",
            "framed_ip_address": "192.168.182.3",
            "framed_ipv6_address": "::ffff:c0a8:b603",
            "framed_ipv6_prefix": "0::/64",
            "framed_interface_id": "0000:ffff:c0a8:b603",
            "delegated_ipv6_prefix": "0::/64",
        }
        data = self._get_accounting_params(**data)
        response = self.post_json(data)
        self.assertEqual(response.status_code, 201)
        self.assertIsNone(response.data)
        self.assertEqual(RadiusAccounting.objects.count(), 1)
        ra = RadiusAccounting.objects.last()
        ra.refresh_from_db()
        data["session_time"] = 0
        data["input_octets"] = 0
        data["output_octets"] = 0
        self.assertEqual(ra.session_time, 0)
        self.assertEqual(ra.input_octets, 0)
        self.assertEqual(ra.output_octets, 0)
        self.assertAcctData(ra, data)

    @freeze_time(START_DATE)
    @capture_any_output()
    @mock.patch(
        "openwisp_radius.api.serializers.RadiusAccountingSerializer.to_representation",
        side_effect=AssertionError,
    )
    @mock.patch("openwisp_radius.api.freeradius_views.radius_accounting_success.send")
    def test_accounting_start_201(self, send, to_representation):
        self.assertEqual(RadiusAccounting.objects.count(), 0)
        data = self.acct_post_data
        data["status_type"] = "Start"
        data = self._get_accounting_params(**data)
        response = self.post_json(data)
        self.assertEqual(response.status_code, 201)
        self.assertIsNone(response.data)
        send.assert_called_once()
        accounting_data = send.call_args.kwargs["accounting_data"]
        self.assertNotIn("organization", accounting_data)
        self.assertNotIn("status_type", accounting_data)
        # Avoid serializing accounting data for an intentionally empty response.
        to_representation.assert_not_called()
        self.assertEqual(RadiusAccounting.objects.count(), 1)
        self.assertAcctData(RadiusAccounting.objects.first(), data)

    @freeze_time(START_DATE)
    @mock.patch("openwisp_radius.api.freeradius_views.radius_accounting_success.send")
    def test_accounting_update_200(self, send):
        self.assertEqual(RadiusAccounting.objects.count(), 0)
        ra = self._create_radius_accounting(**self._acct_initial_data)
        data = self.acct_post_data
        data["status_type"] = "Interim-Update"
        data = self._get_accounting_params(**data)
        response = self.post_json(data)
        self.assertEqual(response.status_code, 200)
        self.assertIsNone(response.data)
        send.assert_called_once()
        accounting_data = send.call_args.kwargs["accounting_data"]
        self.assertNotIn("organization", accounting_data)
        self.assertNotIn("status_type", accounting_data)
        self.assertEqual(RadiusAccounting.objects.count(), 1)
        ra.refresh_from_db()
        self.assertEqual(ra.update_time.timetuple(), now().timetuple())
        data["terminate_cause"] = ""
        self.assertAcctData(ra, data)

    @freeze_time(START_DATE)
    def test_accounting_update_missing_octets(self):
        self.assertEqual(RadiusAccounting.objects.count(), 0)
        ra = self._create_radius_accounting(**self._acct_initial_data)
        data = self.acct_post_data
        data["status_type"] = "Interim-Update"
        data["input_octets"] = ""
        data["output_octets"] = ""
        data = self._get_accounting_params(**data)
        response = self.post_json(data)
        self.assertEqual(response.status_code, 200)
        self.assertIsNone(response.data)
        self.assertEqual(RadiusAccounting.objects.count(), 1)
        ra.refresh_from_db()
        self.assertEqual(ra.update_time.timetuple(), now().timetuple())
        data["terminate_cause"] = ""
        data["input_octets"] = 0
        data["output_octets"] = 0
        self.assertAcctData(ra, data)

    @mock.patch.object(
        app_settings,
        "CALLED_STATION_IDS",
        {
            "test-org": {
                "openvpn_config": [
                    {"host": "127.0.0.1", "port": 7505, "password": "somepassword"}
                ],
                "unconverted_ids": ["00-27-22-F3-FA-F1:hostname"],
            }
        },
    )
    @freeze_time(START_DATE)
    def test_accounting_update_conversion_200(self):
        self.assertEqual(RadiusAccounting.objects.count(), 0)
        ra = self._create_radius_accounting(**self._acct_initial_data)

        with self.subTest("should not overwrite back to unconverted ID"):
            ra.called_station_id = "00-00-11-11-22-22"
            ra.save()
            data = self.acct_post_data
            data["status_type"] = "Interim-Update"
            data = self._get_accounting_params(**data)
            response = self.post_json(data)
            self.assertEqual(response.status_code, 200)
            self.assertIsNone(response.data)
            self.assertEqual(RadiusAccounting.objects.count(), 1)
            ra.refresh_from_db()
            self.assertEqual(ra.called_station_id, "00-00-11-11-22-22")

        with self.subTest("should overwrite if different called station ID"):
            ra.called_station_id = "00-00-11-11-22-22"
            ra.save()
            data = self.acct_post_data
            data["status_type"] = "Interim-Update"
            data = self._get_accounting_params(**data)
            # this called station ID is not in the unconverted_ids list
            # and simulates the situation in which the user roams
            # to a different device and hence the called station ID can change
            data["called_station_id"] = "00-00-22-22-33-33"
            response = self.post_json(data)
            self.assertEqual(response.status_code, 200)
            self.assertIsNone(response.data)
            self.assertEqual(RadiusAccounting.objects.count(), 1)
            ra.refresh_from_db()
            self.assertEqual(ra.called_station_id, "00-00-22-22-33-33")

    @freeze_time(START_DATE)
    @capture_any_output()
    def test_accounting_update(self):
        self.assertEqual(RadiusAccounting.objects.count(), 0)
        with self.subTest("test interim update on unexisting radius accounting"):
            data = self.acct_post_data
            data["status_type"] = "Interim-Update"
            data = self._get_accounting_params(**data)
            response = self.post_json(data)
            self.assertEqual(response.status_code, 201)
            self.assertIsNone(response.data)
            self.assertEqual(RadiusAccounting.objects.count(), 1)
            ra = RadiusAccounting.objects.first()
            self.assertEqual(ra.update_time.timetuple(), now().timetuple())
            data["terminate_cause"] = ""
            self.assertAcctData(ra, data)
        with self.subTest("test interim update on stopped radius accounting"):
            data = {
                **self.acct_post_data,
                "start_time": "2018-03-02T00:43:24.020460+01:00",
                "stop_time": "2018-03-02T00:43:24.020460+01:00",
                "terminate_cause": "User Request",
                "unique_id": "d11a8069e261040d8b01b9135bdb8dc9",
            }
            ra = self._create_radius_accounting(**data)
            self.assertEqual(ra.stop_time, parser.parse(data["stop_time"]))
            self.assertEqual(ra.terminate_cause, data["terminate_cause"])
            data["status_type"] = "Interim-Update"
            response = self.post_json(data)
            self.assertEqual(response.status_code, 200)
            self.assertIsNone(response.data)
            ra.refresh_from_db()
            self.assertEqual(ra.stop_time, None)
            self.assertEqual(ra.terminate_cause, "")

    @freeze_time(START_DATE)
    def test_accounting_stop_200(self):
        self.assertEqual(RadiusAccounting.objects.count(), 0)
        ra = self._create_radius_accounting(**self._acct_initial_data)
        # reload date object in order to store ra.start_time
        ra.refresh_from_db()
        start_time = ra.start_time
        data = self.acct_post_data
        data["status_type"] = "Stop"
        data = self._get_accounting_params(**data)
        response = self.post_json(data)
        self.assertEqual(response.status_code, 200)
        self.assertIsNone(response.data)
        self.assertEqual(RadiusAccounting.objects.count(), 1)
        ra.refresh_from_db()
        self.assertEqual(ra.update_time.timetuple(), now().timetuple())
        self.assertEqual(ra.stop_time.timetuple(), now().timetuple())
        self.assertEqual(ra.start_time, start_time)
        self.assertAcctData(ra, data)

    @freeze_time(START_DATE)
    def test_accounting_stop_empty_octets(self):
        self.assertEqual(RadiusAccounting.objects.count(), 0)
        data = self.acct_post_data
        data.update(
            dict(
                input_octets=9900909,
                output_octets=1513075509,
            )
        )
        ra = self._create_radius_accounting(**data)
        ra.refresh_from_db()
        start_time = ra.start_time
        data = self.acct_post_data
        data.update(
            {
                "status_type": "Stop",
                "terminate_cause": "",
                "input_octets": "",
                "output_octets": "",
            }
        )
        data = self._get_accounting_params(**data)
        response = self.post_json(data)
        self.assertEqual(response.status_code, 200)
        self.assertIsNone(response.data)
        self.assertEqual(RadiusAccounting.objects.count(), 1)
        ra.refresh_from_db()
        self.assertEqual(ra.update_time.timetuple(), now().timetuple())
        self.assertEqual(ra.stop_time.timetuple(), now().timetuple())
        self.assertEqual(ra.start_time, start_time)
        self.assertEqual(ra.input_octets, 9900909)
        self.assertEqual(ra.output_octets, 1513075509)
        self.assertEqual(ra.session_time, 261)

    @freeze_time(START_DATE)
    @capture_any_output()
    def test_accounting_stop_201(self):
        self.assertEqual(RadiusAccounting.objects.count(), 0)
        data = self.acct_post_data
        data["status_type"] = "Stop"
        data = self._get_accounting_params(**data)
        response = self.post_json(data)
        self.assertEqual(response.status_code, 201)
        self.assertIsNone(response.data)
        self.assertEqual(RadiusAccounting.objects.count(), 1)
        ra = RadiusAccounting.objects.first()
        self.assertEqual(ra.update_time.timetuple(), now().timetuple())
        self.assertEqual(ra.stop_time.timetuple(), now().timetuple())
        self.assertEqual(ra.start_time.timetuple(), now().timetuple())
        self.assertAcctData(ra, data)

    def test_user_auth_token_disabled_on_stop(self):
        self._get_org_user()
        radtoken = self._create_radius_token(can_auth=True)
        # Send Accounting stop request
        data = self.acct_post_data
        data.update(username="tester", status_type="Stop")
        data = self._get_accounting_params(**data)
        response = self.post_json(data)
        self.assertEqual(response.status_code, 201)
        radtoken.refresh_from_db()
        self.assertFalse(radtoken.can_auth)

    @mock.patch.object(
        app_settings,
        "DISPOSABLE_RADIUS_USER_TOKEN",
        False,
    )
    def test_user_auth_token_not_disabled_on_stop(self):
        self._get_org_user()
        radtoken = self._create_radius_token(can_auth=True)
        # Send Accounting stop request
        data = self.acct_post_data
        data.update(username="tester", status_type="Stop")
        data = self._get_accounting_params(**data)
        response = self.post_json(data)
        self.assertEqual(response.status_code, 201)
        radtoken.refresh_from_db()
        self.assertTrue(radtoken.can_auth)

    @freeze_time(START_DATE)
    def test_user_auth_token_org_accounting_stop(self):
        self._get_org_user()
        self.org2 = self._create_org(**{"name": "test", "slug": "test"})
        self._create_org_user(**{"organization": self.org2})
        # Start Accounting with first organzation
        response = self.client.post(
            reverse("radius:user_auth_token", args=[self.default_org.slug]),
            {"username": "tester", "password": "tester"},
        )
        data = self._prep_start_acct_data()
        data.update(username="tester")
        response = self.post_json(data)
        self.assertEqual(response.status_code, 201)
        # Get radius token with second organization
        response = self.client.post(
            reverse("radius:user_auth_token", args=[self.org2.slug]),
            {"username": "tester", "password": "tester"},
        )
        # Test RadiusAccounting is terminated with correct cause
        self.assertEqual(
            RadiusAccounting.objects.filter(
                username="tester",
                organization=self.default_org,
                terminate_cause="NAS_Request",
                stop_time__isnull=False,
            ).count(),
            1,
        )

    @freeze_time(START_DATE)
    @capture_any_output()
    def test_radius_accounting_nas_stop_regression(self):
        # create a first RadiusAccounting object to ensure
        # we'll have 2 records when the next test method is executed
        unique_id = uuid.uuid4().hex
        data = self._prep_start_acct_data()
        data.update(
            username="tester",
            stop_time=START_DATE,
            terminate_cause="User-Request",
            unique_id=unique_id,
            session_id=unique_id,
        )
        response = self.post_json(data)
        self.assertEqual(response.status_code, 201)
        self.test_user_auth_token_org_accounting_stop()

    @freeze_time(START_DATE)
    @capture_any_output()
    def test_accounting_400_missing_status_type(self):
        data = self._get_accounting_params(**self.acct_post_data)
        response = self.post_json(data)
        self.assertEqual(response.status_code, 400)
        self.assertIn("status_type", response.data)
        self.assertEqual(RadiusAccounting.objects.count(), 0)

    @freeze_time(START_DATE)
    @capture_any_output()
    def test_accounting_400_invalid_status_type(self):
        data = self.acct_post_data
        data["status_type"] = "INVALID"
        data = self._get_accounting_params(**data)
        response = self.post_json(data)
        self.assertEqual(response.status_code, 400)
        self.assertIn("status_type", response.data)
        self.assertEqual(RadiusAccounting.objects.count(), 0)

    @freeze_time(START_DATE)
    @mock.patch("logging.Logger.warn")
    def test_accounting_400_validation_error(self, mocked_logger):
        data = self.acct_post_data
        data["status_type"] = "Start"
        del data["nas_ip_address"]
        data = self._get_accounting_params(**data)
        response = self.post_json(data)
        self.assertEqual(response.status_code, 400)
        self.assertIn("nas_ip_address", response.data)
        self.assertEqual(RadiusAccounting.objects.count(), 0)
        expected_error_string = (
            "{'nas_ip_address': "
            "[ErrorDetail(string='This field is required.', "
            "code='required')]}"
        )
        mocked_logger.assert_called_with(
            "Freeradius accounting request failed.\n"
            f"Error: {expected_error_string}\n"
            f"Request payload: {data}"
        )

    @freeze_time(START_DATE)
    @mock.patch("logging.Logger.warn")
    @capture_any_output()
    def test_accounting_interim_update_openwisp_closed_session(self, mocked_logger):
        org2 = self._create_org(name="org2", slug="org2")
        org2.radius_settings = OrganizationRadiusSettings.objects.create(
            organization=org2
        )
        org2.save()
        self.assertEqual(RadiusAccounting.objects.count(), 0)

        # Create RadiusAccounting object with "default" organization
        data = self.acct_post_data
        data["status_type"] = "Interim-Update"
        data = self._get_accounting_params(**data)
        response = self.post_json(data)
        self.assertEqual(response.status_code, 201)
        self.assertEqual(RadiusAccounting.objects.count(), 1)

        # Create RadiusAccounting object with "org2" organization
        org2_data = self.acct_post_data
        org2_data["status_type"] = "Interim-Update"
        org2_data["unique_id"] = "42"
        org2_data = self._get_accounting_params(**org2_data)
        response = self.client.post(
            self._acct_url,
            data=json.dumps(org2_data),
            HTTP_AUTHORIZATION=f"Bearer {org2.pk} {org2.radius_settings.token}",
            content_type="application/json",
        )
        self.assertEqual(response.status_code, 201)
        self.assertEqual(RadiusAccounting.objects.count(), 2)

        # Send Interim-Update request for "default" organization
        # with Authorization header containing "org2" credentials.
        response = self.client.post(
            self._acct_url,
            data=json.dumps(data),
            HTTP_AUTHORIZATION=f"Bearer {org2.pk} {org2.radius_settings.token}",
            content_type="application/json",
        )
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.data, None)

    @freeze_time(START_DATE)
    def test_accounting_start_disabled_org_403(self):
        self.default_org.is_active = False
        self.default_org.save()
        data = self._prep_start_acct_data()
        response = self.post_json(data)
        self.assertEqual(response.status_code, 403)
        self.assertEqual(RadiusAccounting.objects.count(), 0)

    @freeze_time(START_DATE)
    def test_accounting_start_disabled_org_existing_session_403(self):
        ra = self._create_radius_accounting(**self._acct_initial_data)
        self.default_org.is_active = False
        self.default_org.save()
        data = self._prep_start_acct_data()
        response = self.post_json(data)
        self.assertEqual(response.status_code, 403)
        ra.refresh_from_db()
        self.assertEqual(ra.stop_time, None)
        self.assertEqual(ra.input_octets, 0)

    @freeze_time(START_DATE)
    def test_accounting_interim_update_disabled_org_200(self):
        ra = self._create_radius_accounting(**self._acct_initial_data)
        self.default_org.is_active = False
        self.default_org.save()
        data = self.acct_post_data
        data["status_type"] = "Interim-Update"
        data = self._get_accounting_params(**data)
        response = self.post_json(data)
        self.assertEqual(response.status_code, 200)
        self.assertEqual(RadiusAccounting.objects.count(), 1)
        ra.refresh_from_db()
        self.assertEqual(ra.input_octets, int(data["input_octets"]))

    @freeze_time(START_DATE)
    def test_accounting_interim_update_disabled_org_new_session_201(self):
        # An Interim-Update for an unknown unique ID must still create an
        # accounting record for a disabled organization. Only Start is blocked.
        self.default_org.is_active = False
        self.default_org.save()
        data = self.acct_post_data
        data["status_type"] = "Interim-Update"
        data = self._get_accounting_params(**data)
        response = self.post_json(data)
        self.assertEqual(response.status_code, 201)
        self.assertEqual(RadiusAccounting.objects.count(), 1)

    @freeze_time(START_DATE)
    def test_accounting_stop_disabled_org_200(self):
        ra = self._create_radius_accounting(**self._acct_initial_data)
        self.default_org.is_active = False
        self.default_org.save()
        data = self.acct_post_data
        data["status_type"] = "Stop"
        data = self._get_accounting_params(**data)
        response = self.post_json(data)
        self.assertEqual(response.status_code, 200)
        ra.refresh_from_db()
        self.assertEqual(ra.stop_time.timetuple(), now().timetuple())

    @freeze_time(START_DATE)
    def test_accounting_interim_update_cross_org_disabled_org_200(self):
        # the org whose credentials are used to authenticate the request
        # is disabled; the interim-update-on-unseen-unique_id corner case
        # for the *other* organization's session must still return 200,
        # not 403, since only "Start" is blocked.
        org2 = self._create_org(name="org2", slug="org2")
        org2.radius_settings = OrganizationRadiusSettings.objects.create(
            organization=org2
        )
        org2.save()
        org2.is_active = False
        org2.save()
        data = self.acct_post_data
        data["status_type"] = "Interim-Update"
        data = self._get_accounting_params(**data)
        response = self.post_json(data)
        self.assertEqual(response.status_code, 201)
        self.assertEqual(RadiusAccounting.objects.count(), 1)

        response = self.client.post(
            self._acct_url,
            data=json.dumps(data),
            HTTP_AUTHORIZATION=f"Bearer {org2.pk} {org2.radius_settings.token}",
            content_type="application/json",
        )
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.data, None)
        self.assertEqual(RadiusAccounting.objects.count(), 1)

    @freeze_time(START_DATE)
    def test_accounting_on_disabled_org_200(self):
        self.default_org.is_active = False
        self.default_org.save()
        data = {
            "status_type": "Accounting-On",
            "session_id": "",
            "unique_id": "569533dad629d47d8b122826d3ed7f3d",
            "username": "",
            "realm": "",
            "nas_ip_address": "192.168.182.1",
            "nas_port_id": "",
            "nas_port_type": "Wireless-802.11",
            "session_time": "",
            "authentication": "",
            "input_octets": "",
            "output_octets": "",
            "called_station_id": "C0-4A-00-EE-D1-0D",
            "calling_station_id": "00-00-00-00-00-00",
            "terminate_cause": "",
            "service_type": "",
            "framed_protocol": "",
            "framed_ip_address": "",
            "framed_ipv6_address": "",
            "framed_ipv6_prefix": "",
            "framed_interface_id": "",
            "delegated_ipv6_prefix": "",
        }
        data = self._get_accounting_params(**data)
        response = self.post_json(data)
        self.assertEqual(response.status_code, 200)
        self.assertIsNone(response.data)

    def test_accounting_list_200(self):
        data1 = self.acct_post_data
        data1.update(
            dict(
                session_id="35000006",
                unique_id="75058e50",
                input_octets=9900909,
                output_octets=1513075509,
            )
        )
        self._create_radius_accounting(**data1)
        data2 = self.acct_post_data
        data2.update(
            dict(
                session_id="40111116",
                unique_id="12234f69",
                input_octets=3000909,
                output_octets=1613176609,
            )
        )
        self._create_radius_accounting(**data2)
        data3 = self.acct_post_data
        data3.update(
            dict(
                session_id="89897654",
                unique_id="99144d60",
                input_octets=4440909,
                output_octets=1119074409,
            )
        )
        self._create_radius_accounting(**data3)
        response = self.client.get(
            f"{self._acct_url}?page_size=1&page=1",
            HTTP_AUTHORIZATION=self.auth_header,
        )
        self.assertEqual(len(response.json()), 1)
        self.assertEqual(response.status_code, 200)
        item = response.data[0]
        self.assertEqual(item["output_octets"], data3["output_octets"])
        self.assertEqual(item["input_octets"], data3["input_octets"])
        self.assertEqual(item["nas_ip_address"], "172.16.64.91")
        self.assertEqual(item["calling_station_id"], "5c:7d:c1:72:a7:3b")
        response = self.client.get(
            f"{self._acct_url}?page_size=1&page=2",
            HTTP_AUTHORIZATION=self.auth_header,
        )
        self.assertEqual(len(response.json()), 1)
        self.assertEqual(response.status_code, 200)
        item = response.data[0]
        self.assertEqual(item["output_octets"], data2["output_octets"])
        self.assertEqual(item["nas_ip_address"], "172.16.64.91")
        self.assertEqual(item["input_octets"], data2["input_octets"])
        self.assertEqual(item["called_station_id"], "00-27-22-F3-FA-F1:hostname")
        response = self.client.get(
            f"{self._acct_url}?page_size=1&page=3",
            HTTP_AUTHORIZATION=self.auth_header,
        )
        self.assertEqual(len(response.json()), 1)
        self.assertEqual(response.status_code, 200)
        item = response.data[0]
        self.assertEqual(item["username"], "admin")
        self.assertEqual(item["calling_station_id"], "5c:7d:c1:72:a7:3b")
        self.assertEqual(item["output_octets"], data1["output_octets"])
        self.assertEqual(item["input_octets"], data1["input_octets"])

    def test_accounting_filter_username(self):
        data1 = self.acct_post_data
        data1.update(dict(username="test_user", unique_id="75058e50"))
        self._create_radius_accounting(**data1)
        data2 = self.acct_post_data
        data2.update(dict(username="admin", unique_id="99144d60"))
        self._create_radius_accounting(**data2)
        response = self.client.get(
            f"{self._acct_url}?username=test_user",
            HTTP_AUTHORIZATION=self.auth_header,
        )
        self.assertEqual(len(response.json()), 1)
        self.assertEqual(response.status_code, 200)
        item = response.data[0]
        self.assertEqual(item["username"], "test_user")

    def test_accounting_filter_called_station_id(self):
        data1 = self.acct_post_data
        data1.update(dict(called_station_id="E0-CA-40-EE-D1-0D", unique_id="99144d60"))
        self._create_radius_accounting(**data1)
        data2 = self.acct_post_data
        data2.update(dict(called_station_id="C0-CA-40-FE-E1-9D", unique_id="85144d60"))
        self._create_radius_accounting(**data2)
        response = self.client.get(
            f"{self._acct_url}?called_station_id=E0-CA-40-EE-D1-0D",
            HTTP_AUTHORIZATION=self.auth_header,
        )
        self.assertEqual(len(response.json()), 1)
        self.assertEqual(response.status_code, 200)
        item = response.data[0]
        self.assertEqual(item["called_station_id"], "E0-CA-40-EE-D1-0D")

    def test_accounting_filter_calling_station_id(self):
        data1 = self.acct_post_data
        data1.update(dict(calling_station_id="4c:8d:c2:80:a7:4c", unique_id="99144d60"))
        self._create_radius_accounting(**data1)
        data2 = self.acct_post_data
        data2.update(dict(calling_station_id="5c:6d:c2:80:a7:4c", unique_id="85144d60"))
        self._create_radius_accounting(**data2)
        response = self.client.get(
            f"{self._acct_url}?calling_station_id=4c:8d:c2:80:a7:4c",
            HTTP_AUTHORIZATION=self.auth_header,
        )
        self.assertEqual(len(response.json()), 1)
        self.assertEqual(response.status_code, 200)
        item = response.data[0]
        self.assertEqual(item["calling_station_id"], "4c:8d:c2:80:a7:4c")

    @freeze_time(START_DATE)
    def test_accounting_filter_start_time(self):
        data1 = self.acct_post_data
        data1.update(dict(unique_id="99144d60"))
        self._create_radius_accounting(**data1)
        data2 = self.acct_post_data
        data2.update(
            dict(start_time="2018-03-02T00:43:24.020460+01:00", unique_id="85144d60")
        )
        ra = self._create_radius_accounting(**data2)
        response = self.client.get(
            f"{self._acct_url}?start_time=2018-03-01",
            HTTP_AUTHORIZATION=self.auth_header,
        )
        self.assertEqual(len(response.json()), 2)
        self.assertEqual(response.status_code, 200)
        item = response.data[-1]
        self.assertEqual(parser.parse(item["start_time"]), ra.start_time)

    @freeze_time(START_DATE)
    def test_accounting_filter_stop_time(self):
        data1 = self.acct_post_data
        data1.update(
            dict(
                start_time=START_DATE,
                stop_time=START_DATE.replace("04-20", "04-21"),
                unique_id="99144d60",
            )
        )
        self._create_radius_accounting(**data1)
        data2 = self.acct_post_data
        stop_time = "2018-03-02T11:43:24.020460+01:00"
        data2.update(
            dict(
                start_time="2018-03-02T10:43:24.020460+01:00",
                stop_time=stop_time,
                unique_id="85144d60",
            )
        )
        ra = self._create_radius_accounting(**data2)
        response = self.client.get(
            f"{self._acct_url}?stop_time=2018-03-02 21:43:25",
            HTTP_AUTHORIZATION=self.auth_header,
        )
        self.assertEqual(len(response.json()), 1)
        self.assertEqual(response.status_code, 200)
        item = response.data[0]
        self.assertEqual(parser.parse(item["stop_time"]), ra.stop_time)

    @freeze_time("2023-10-25T22:14:09+01:00")
    def test_accounting_filter_is_open(self):
        data1 = self.acct_post_data
        data1.update(dict(stop_time=None, unique_id="99144d60"))
        ra = self._create_radius_accounting(**data1)
        data2 = self.acct_post_data
        data2.update(dict(unique_id="85144d60"))
        self._create_radius_accounting(**data2)
        # The old session gets closed automatically, fetch the
        # updated object from the database.
        ra.refresh_from_db(fields=["stop_time"])
        response = self.client.get(
            f"{self._acct_url}?is_open=true",
            HTTP_AUTHORIZATION=self.auth_header,
        )
        self.assertEqual(len(response.json()), 1)
        self.assertEqual(response.status_code, 200)
        item = response.data[0]
        self.assertEqual(item["stop_time"], None)
        response = self.client.get(
            f"{self._acct_url}?is_open=false",
            HTTP_AUTHORIZATION=self.auth_header,
        )
        self.assertEqual(len(response.json()), 1)
        self.assertEqual(response.status_code, 200)
        item = response.data[0]
        self.assertEqual(parser.parse(item["stop_time"]), ra.stop_time)

    @freeze_time(START_DATE)
    def test_coova_accounting_on_200(self):
        self.assertEqual(RadiusAccounting.objects.count(), 0)
        data = {
            "status_type": "Accounting-On",
            "session_id": "",
            "unique_id": "569533dad629d47d8b122826d3ed7f3d",
            "username": "",
            "realm": "",
            "nas_ip_address": "192.168.182.1",
            "nas_port_id": "",
            "nas_port_type": "Wireless-802.11",
            "session_time": "",
            "authentication": "",
            "input_octets": "",
            "output_octets": "",
            "called_station_id": "C0-4A-00-EE-D1-0D",
            "calling_station_id": "00-00-00-00-00-00",
            "terminate_cause": "",
            "service_type": "",
            "framed_protocol": "",
            "framed_ip_address": "",
            "framed_ipv6_address": "",
            "framed_ipv6_prefix": "",
            "framed_interface_id": "",
            "delegated_ipv6_prefix": "",
        }
        data = self._get_accounting_params(**data)
        response = self.post_json(data)
        self.assertEqual(response.status_code, 200)
        self.assertIsNone(response.data)
        self.assertEqual(RadiusAccounting.objects.count(), 0)

    @freeze_time(START_DATE)
    def test_coova_accounting_off_200(self):
        self.assertEqual(RadiusAccounting.objects.count(), 0)
        data = {
            "status_type": "Accounting-Off",
            "session_id": "",
            "unique_id": "569533dad629d47d8b122826d3ed7f3d",
            "username": "",
            "realm": "",
            "nas_ip_address": "192.168.182.1",
            "nas_port_id": "",
            "nas_port_type": "Wireless-802.11",
            "session_time": "",
            "authentication": "",
            "input_octets": "",
            "output_octets": "",
            "called_station_id": "C0-4A-00-EE-D1-0D",
            "calling_station_id": "00-00-00-00-00-00",
            "terminate_cause": "0",
            "service_type": "",
            "framed_protocol": "",
            "framed_ip_address": "",
            "framed_ipv6_address": "",
            "framed_ipv6_prefix": "",
            "framed_interface_id": "",
            "delegated_ipv6_prefix": "",
        }
        response = self.post_json(data)
        self.assertEqual(response.status_code, 200)
        self.assertIsNone(response.data)
        self.assertEqual(RadiusAccounting.objects.count(), 0)

    def test_accounting_when_nas_using_pfsense_started(self):
        data = {
            "status_type": "Accounting-On",
            "session_id": "",
            "unique_id": "bc184fc97e3d58a9583d2ca5bc2ee210",
            "username": "",
            "realm": "",
            "nas_ip_address": "10.0.0.14",
            "nas_port_id": "",
            "nas_port_type": "",
            "session_time": "",
            "authentication": "RADIUS",
            "input_octets": "",
            "output_octets": "",
            "called_station_id": "00:00:45:a7:73:e3:owisp_gw1",
            "calling_station_id": "",
            "terminate_cause": "",
            "service_type": "Login-User",
            "framed_protocol": "",
            "framed_ip_address": "",
        }
        response = self.client.post(
            self._acct_url,
            data=json.dumps(data),
            content_type="application/json",
        )
        self.assertEqual(response.status_code, 200)
        self.assertIsNone(response.data)

    def test_get_authorize_view(self):
        url = f"{reverse('radius:authorize')}{self.token_querystring}"
        r = self.client.get(url, HTTP_ACCEPT="text/html")
        self.assertEqual(r.status_code, 405)
        expected = f'<form action="{reverse("radius:authorize")}'
        self.assertIn(expected, r.content.decode())

    def test_accounting_start_403(self):
        data = self.acct_post_data
        data["status_type"] = "Start"
        data["organization"] = str(self.default_org.pk)
        data = self._get_accounting_params(**data)
        response = self.post_json(data)
        self.assertEqual(response.status_code, 403)
        self.assertIn("setting the organization", str(response.data["detail"]))

    def test_accounting_show_only_token_org(self):
        org = Organization.objects.create(name="org1")
        self.assertEqual(RadiusAccounting.objects.count(), 0)
        nas_ip = "127.0.0.1"
        test1 = RadiusAccounting(
            session_id="asd1", organization=org, nas_ip_address=nas_ip, unique_id="123"
        )
        test1.full_clean()
        test1.save()
        test2 = RadiusAccounting(
            session_id="asd2",
            organization=self.default_org,
            nas_ip_address=nas_ip,
            unique_id="1234",
        )
        test2.full_clean()
        test2.save()
        data = self.client.get(self._acct_url, HTTP_AUTHORIZATION=self.auth_header)
        self.assertEqual(len(data.json()), 1)
        self.assertEqual(data.json()[0]["organization"], str(self.default_org.pk))

    def test_user_accounting_list_empty_diff_organization(self):
        self.test_accounting_start_200()
        self._get_org_user()
        with self.subTest("Auth Token"):
            self._login_and_obtain_auth_token(username="tester")
            response = self.client.get(f"{self._acct_url}?username=tester")
            self.assertEqual(response.status_code, 200)
            self.assertEqual(len(response.json()), 0)
        with self.subTest("HTTP Auth"):
            response = self.client.get(
                f"{self._acct_url}?username=tester", HTTP_AUTHORIZATION=self.auth_header
            )
            self.assertEqual(response.status_code, 200)
            self.assertEqual(len(response.json()), 0)

    @freeze_time(START_DATE)
    def test_accounting_on_closes_stale_sessions(self):
        stale_user = self._create_user(username="stale_user", email="stale@user.com")
        self._create_org_user(user=stale_user)
        stale_session_data = self.acct_post_data.copy()
        stale_session_data.update(
            {
                "unique_id": "stale-session-1",
                "called_station_id": "AA-BB-CC-DD-EE-FF",
                "username": stale_user.username,
                "stop_time": None,
            }
        )
        stale_session = self._create_radius_accounting(**stale_session_data)
        self.assertIsNone(stale_session.stop_time)
        other_user = self._create_user(username="other_user", email="other@user.com")
        self._create_org_user(user=other_user)
        other_session_data = self.acct_post_data.copy()
        other_session_data.update(
            {
                "unique_id": "other-session-1",
                "called_station_id": "11-22-33-44-55-66",
                "username": other_user.username,
                "stop_time": None,
            }
        )
        other_session = self._create_radius_accounting(**other_session_data)
        self.assertIsNone(other_session.stop_time)
        self.assertEqual(RadiusAccounting.objects.count(), 2)
        # Simulate Accounting-On packet from the first NAS
        accounting_on_data = {
            "status_type": "Accounting-On",
            "session_id": "c2bc87808f568e3c",
            "unique_id": "2d124bdc1d269430629970d5f0bb7113",
            "username": "",
            "realm": "",
            "nas_ip_address": "192.168.0.4",
            "nas_port_id": "0",
            "nas_port_type": "",
            "session_time": "",
            "authentication": "",
            "input_octets": "",
            "output_octets": "",
            "called_station_id": "AA-BB-CC-DD-EE-FF",
            "calling_station_id": "",
            "terminate_cause": "",
            "service_type": "",
            "framed_protocol": "",
            "framed_ip_address": "",
        }
        response = self.client.post(
            self._acct_url,
            data=json.dumps(accounting_on_data),
            content_type="application/json",
        )
        self.assertEqual(response.status_code, 200)
        self.assertIsNone(response.data)
        self.assertEqual(RadiusAccounting.objects.count(), 2)
        stale_session.refresh_from_db()
        self.assertIsNotNone(stale_session.stop_time)
        self.assertEqual(stale_session.terminate_cause, "NAS-Reboot")
        # Session from other NAS unaffected
        other_session.refresh_from_db()
        self.assertIsNone(other_session.stop_time)

    @freeze_time(START_DATE)
    def test_accounting_stop_stores_maximum_session_time(self):
        session = self._create_radius_accounting(**self._acct_initial_data)
        data = self.acct_post_data
        data.update(status_type="Stop", session_time="4294967295")
        response = self.post_json(self._get_accounting_params(**data))
        self.assertEqual(response.status_code, 200)
        session.refresh_from_db()
        self.assertEqual(session.session_time, 4_294_967_295)

    @freeze_time(START_DATE)
    @mock.patch("logging.Logger.warn")
    def test_accounting_rejects_out_of_range_session_time(self, mocked_logger):
        session = self._create_radius_accounting(**self._acct_initial_data)
        data = self.acct_post_data
        data["status_type"] = "Interim-Update"

        with self.subTest("Below zero"):
            response = self.post_json(
                self._get_accounting_params(**dict(data, session_time="-1"))
            )
            self.assertEqual(response.status_code, 400)
            self.assertEqual(response.data["session_time"][0].code, "min_value")
            session.refresh_from_db()
            self.assertEqual(session.session_time, 0)

        with self.subTest("Above the RADIUS maximum"):
            response = self.post_json(
                self._get_accounting_params(**dict(data, session_time="4294967296"))
            )
            self.assertEqual(response.status_code, 400)
            self.assertEqual(response.data["session_time"][0].code, "max_value")
            session.refresh_from_db()
            self.assertEqual(session.session_time, 0)


class TestTransactionFreeradiusApi(
    AcctMixin,
    ApiTokenMixin,
    BaseTransactionTestCase,
):
    def test_authorize_200_with_replies(self):
        user = self._get_org_user().user
        rug = user.radiususergroup_set.first()
        reply1 = RadiusGroupReply(
            group=rug.group, attribute="Session-Timeout", op="=", value="3600"
        )
        reply1.full_clean()
        reply1.save()
        reply2 = RadiusGroupReply(
            group=rug.group, attribute="Idle-Timeout", op="=", value="500"
        )
        reply2.full_clean()
        reply2.save()
        post_url = f"{reverse('radius:authorize')}{self.token_querystring}"
        response = self.client.post(
            post_url, {"username": "tester", "password": "tester"}
        )
        self.assertEqual(response.status_code, 200)
        expected = _AUTH_TYPE_ACCEPT_RESPONSE.copy()
        expected.update(
            {
                "Session-Timeout": {"op": "=", "value": "3600"},
                "Idle-Timeout": {"op": "=", "value": "500"},
            }
        )
        self.assertEqual(
            response.data,
            expected,
        )

    def test_authorize_counters_reply_interaction(self):
        user = self._get_org_user().user
        rug = user.radiususergroup_set.first()
        reply = RadiusGroupReply(
            group=rug.group, attribute="Session-Timeout", op="=", value="3600"
        )
        reply.full_clean()
        reply.save()

        with self.subTest("remaining lower than reply"):
            with mock.patch(_BASE_COUNTER_CHECK) as mocked_check:
                mocked_check.return_value = 1200
                response = self._authorize_user(auth_header=self.auth_header)
                self.assertEqual(mocked_check.call_count, 2)
                self.assertEqual(response.status_code, 200)
                expected = _AUTH_TYPE_ACCEPT_RESPONSE.copy()
                expected["Session-Timeout"] = 1200
                expected["CoovaChilli-Max-Total-Octets"] = 1200
                self.assertEqual(response.data, expected)

        with self.subTest("remaining higher than reply"):
            with mock.patch(_BASE_COUNTER_CHECK) as mocked_check:
                mocked_check.return_value = 3000000000
                response = self._authorize_user(auth_header=self.auth_header)
                self.assertEqual(mocked_check.call_count, 2)
                self.assertEqual(response.status_code, 200)
                expected = _AUTH_TYPE_ACCEPT_RESPONSE.copy()
                expected["Session-Timeout"] = {"op": "=", "value": "3600"}
                self.assertEqual(response.data, expected)

        with self.subTest("Counters disabled"):
            with mock.patch.object(app_settings, "COUNTERS", []):
                with self.assertNumQueries(7):
                    response = self._authorize_user(auth_header=self.auth_header)
                self.assertEqual(response.status_code, 200)
                expected = {
                    "control:Auth-Type": "Accept",
                    "Session-Timeout": {"op": "=", "value": "3600"},
                }
                self.assertEqual(response.data, expected)

        original_reply_value = reply.value
        with self.subTest("incorrect reply value"):
            reply.value = "broken"
            reply.save(update_fields=["value"])
            mocked_check.return_value = 1200
            with mock.patch.object(utils_logger, "warning") as mocked_warning:
                response = self._authorize_user(auth_header=self.auth_header)
                mocked_warning.assert_called_once_with(
                    'Session-Timeout value ("broken") cannot be converted to integer.'
                )
            self.assertEqual(mocked_check.call_count, 2)
            self.assertEqual(response.status_code, 200)
            expected = _AUTH_TYPE_ACCEPT_RESPONSE.copy()
            expected["Session-Timeout"] = 10800
            expected["CoovaChilli-Max-Total-Octets"] = 3000000000
            self.assertEqual(response.data, expected)
        reply.value = original_reply_value
        reply.save(update_fields=["value"])

        with self.subTest("remaining is None"):
            with mock.patch(_BASE_COUNTER_CHECK) as mocked_check:
                mocked_check.return_value = None
                response = self._authorize_user(auth_header=self.auth_header)
                self.assertEqual(mocked_check.call_count, 2)
                expected = _AUTH_TYPE_ACCEPT_RESPONSE.copy()
                expected["Session-Timeout"] = {"op": "=", "value": "3600"}
                del expected["CoovaChilli-Max-Total-Octets"]
                self.assertEqual(response.data, expected)

    @freeze_time(START_DATE)
    def test_authorize_overlapping_traffic_counters(self):
        user = self._get_org_user().user
        group = user.radiususergroup_set.first().group
        monthly_check = self._create_radius_groupcheck(
            group=group, attribute="Max-Monthly-Session-Traffic", value="2000000000"
        )
        self._create_radius_accounting(
            **dict(self._acct_initial_data, input_octets=50000, output_octets=60000),
            username=user.username,
            start_time=now(),
        )
        counters = app_settings.COUNTERS
        for monthly_limit in (2000000000, 3000000000, 4000000000):
            for reverse_order in (False, True):
                with self.subTest(
                    monthly_limit=monthly_limit, reverse_order=reverse_order
                ):
                    monthly_check.value = str(monthly_limit)
                    monthly_check.save(update_fields=["value"])
                    ordered_counters = counters[::-1] if reverse_order else counters
                    with mock.patch.object(app_settings, "COUNTERS", ordered_counters):
                        response = self._authorize_user(auth_header=self.auth_header)
                    self.assertEqual(response.status_code, 200)
                    expected = _AUTH_TYPE_ACCEPT_RESPONSE.copy()
                    expected["CoovaChilli-Max-Total-Octets"] = (
                        min(3000000000, monthly_limit) - 110000
                    )
                    self.assertEqual(response.data, expected)

    def test_authorize_200(self):
        self._get_org_user()
        response = self._authorize_user(auth_header=self.auth_header)
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.data, _AUTH_TYPE_ACCEPT_RESPONSE)

    def test_authorize_200_querystring(self):
        self._get_org_user()
        post_url = f"{reverse('radius:authorize')}{self.token_querystring}"
        response = self.client.post(
            post_url, {"username": "tester", "password": "tester"}
        )
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.data, _AUTH_TYPE_ACCEPT_RESPONSE)

    @capture_stderr()
    def test_authorize_counters_exception_handling(self):
        self._get_org_user()
        truncated_accept_response = {"control:Auth-Type": "Accept"}

        with self.subTest("SkipCheck"):
            with mock.patch(_BASE_COUNTER_CHECK) as mocked_check:
                mocked_check.side_effect = SkipCheck(
                    message="Skip test",
                    level="error",
                    logger=logging,
                )
                response = self._authorize_user(auth_header=self.auth_header)
                self.assertEqual(mocked_check.call_count, 2)
                self.assertEqual(response.status_code, 200)
                self.assertEqual(response.data, truncated_accept_response)

        with self.subTest("MaxQuotaReached"):
            with mock.patch(_BASE_COUNTER_CHECK) as mocked_check:
                mocked_check.side_effect = MaxQuotaReached(
                    message="MaxQuotaReached",
                    level="info",
                    logger=logging,
                    reply_message="reply MaxQuotaReached",
                )
                response = self._authorize_user(auth_header=self.auth_header)
                mocked_check.assert_called_once()
                self.assertEqual(response.status_code, 200)
                expected = _AUTH_TYPE_REJECT_RESPONSE.copy()
                expected["Reply-Message"] = "reply MaxQuotaReached"
                self.assertEqual(response.data, expected)

        with self.subTest("Unexpected exception"):
            with mock.patch(_BASE_COUNTER_CHECK) as mocked_check:
                mocked_check.side_effect = ValueError("Unexpected error")
                response = self._authorize_user(auth_header=self.auth_header)
                self.assertEqual(mocked_check.call_count, 2)
                self.assertEqual(response.status_code, 200)
                self.assertEqual(response.data, truncated_accept_response)

    @mock.patch.object(app_settings, "SIMULTANEOUS_USE_ENABLED", True)
    def test_authorize_simultaneous_use(self):
        user = self._get_org_user().user
        group = user.radiususergroup_set.first().group
        self._create_radius_groupreply(
            group=group,
            groupname=group.name,
            attribute="Idle-Timeout",
            op="=",
            value="240",
        )
        org2 = self._create_org(name="org2")
        self._create_org_user(organization=org2, user=user)

        with self.subTest("Authorization within simultaneous use limit"):
            simultaneous_use_check = self._create_radius_groupcheck(
                group=group,
                groupname=group.name,
                attribute="Simultaneous-Use",
                op=":=",
                value="2",
            )

            # Create one open session (within limit of 2)
            acct_data = self.acct_post_data
            acct_data.update(
                {
                    "username": user.username,
                    "unique_id": "test_session_1",
                    "stop_time": None,
                }
            )
            self._create_radius_accounting(**acct_data)

            # Authorization should succeed
            response = self._authorize_user(auth_header=self.auth_header)
            self.assertEqual(response.status_code, 200)
            self.assertEqual(response.data["control:Auth-Type"], "Accept")

        with self.subTest("Authorization exceeding simultaneous use limit"):
            RadiusGroupCheck.objects.filter(id=simultaneous_use_check.id).update(
                value="1"
            )

            # Already have one open session (at the limit of 1)
            response = self._authorize_user(auth_header=self.auth_header)
            self.assertEqual(response.status_code, 401)
            self.assertEqual(response.data["control:Auth-Type"], "Reject")
            self.assertEqual(
                response.data["Reply-Message"],
                "You are already logged in - access denied",
            )
            self.assertEqual(
                response.data["Idle-Timeout"],
                {"op": "=", "value": "240"},
            )

        simultaneous_use_check.refresh_from_db(fields=["value"])
        with self.subTest("Same device reauth on same NAS is allowed"):
            # User already has one open session (at the limit of 1)
            self.assertEqual(simultaneous_use_check.value, "1")
            self.assertEqual(
                RadiusAccounting.objects.filter(
                    username=user.username, stop_time=None
                ).count(),
                1,
            )

            # Re-authentication from the same device and NAS should be allowed
            response = self._authorize_user(
                auth_header=self.auth_header,
                extra_payload={
                    "called_station_id": self.acct_post_data["called_station_id"],
                    "calling_station_id": self.acct_post_data["calling_station_id"],
                },
            )
            self.assertEqual(response.status_code, 200)
            self.assertEqual(response.data["control:Auth-Type"], "Accept")

        simultaneous_use_check.refresh_from_db(fields=["value"])
        with self.subTest("Authorization from different device on same NAS is denied"):
            # User already has one open session (at the limit of 1)
            self.assertEqual(simultaneous_use_check.value, "1")
            self.assertEqual(
                RadiusAccounting.objects.filter(
                    username=user.username, stop_time=None
                ).count(),
                1,
            )

            response = self._authorize_user(
                auth_header=self.auth_header,
                extra_payload={
                    "calling_station_id": "11:22:33:44:55:66",
                    "called_station_id": self.acct_post_data["called_station_id"],
                },
            )
            self.assertEqual(response.status_code, 401)
            self.assertEqual(
                response.data["control:Auth-Type"],
                "Reject",
            )

        with self.subTest("Closed sessions are ignored"):
            # Keep limit at 1 and Close all previously open sessions
            RadiusAccounting.objects.filter(stop_time=None).update(
                stop_time="2025-08-12T23:00:24.020460+01:00"
            )

            # Authorization should succeed (closed sessions don't count)
            response = self._authorize_user(auth_header=self.auth_header)
            self.assertEqual(response.status_code, 200)
            self.assertEqual(response.data["control:Auth-Type"], "Accept")

        with self.subTest("Open session in different org is ignored"):
            # Keep limit at 1 and create an open session for the user in org2
            self._create_radius_accounting(
                **{
                    **self.acct_post_data,
                    "username": user.username,
                    "unique_id": "test_session_org2",
                    "stop_time": None,
                    "organization": org2,
                }
            )

            # Authorization should succeed (session in different org doesn't count)
            response = self._authorize_user(auth_header=self.auth_header)
            self.assertEqual(response.status_code, 200)
            self.assertEqual(response.data["control:Auth-Type"], "Accept")

        with self.subTest("Zero limit allows unlimited simultaneous sessions"):
            RadiusGroupCheck.objects.filter(id=simultaneous_use_check.id).update(
                value="0"
            )

            # Create multiple open sessions
            acct_data.update(
                {
                    "username": user.username,
                    "stop_time": None,
                    "session_time": 1,
                    "input_octets": 0,
                    "output_octets": 0,
                }
            )
            for i in range(2, 4):  # Create 2 more sessions (total 3)
                acct_data["unique_id"] = f"test_session_{i}"
                self._create_radius_accounting(**acct_data)

            # Authorization should still succeed with unlimited sessions
            response = self._authorize_user(auth_header=self.auth_header)
            self.assertEqual(response.status_code, 200)
            self.assertEqual(response.data["control:Auth-Type"], "Accept")

    @mock.patch.object(app_settings, "SIMULTANEOUS_USE_ENABLED", False)
    @mock.patch("openwisp_radius.api.freeradius_views.RadiusAccounting.objects.count")
    def test_authorize_simultaneous_use_disabled_in_settings(self, mocked_count):
        user = self._get_org_user().user
        group = user.radiususergroup_set.first().group
        self._create_radius_groupcheck(
            group=group,
            groupname=group.name,
            attribute="Simultaneous-Use",
            op=":=",
            value="1",
        )

        # Create an open session that would normally exceed limit
        acct_data = self.acct_post_data
        acct_data.update({"username": user.username, "stop_time": None})  # Open session
        self._create_radius_accounting(**acct_data)

        # Authorization should succeed (check is disabled)
        response = self._authorize_user(auth_header=self.auth_header)
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.data["control:Auth-Type"], "Accept")
        mocked_count.assert_not_called()

    def test_authorize_radius_token_200(self):
        self._get_org_user()
        rad_token = self._login_and_obtain_auth_token()
        response = self._authorize_user(password=rad_token)
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.data, _AUTH_TYPE_ACCEPT_RESPONSE)

    @mock.patch.object(registration, "AUTHORIZE_UNVERIFIED", ["mobile_phone"])
    def test_authorize_unverified_user_with_special_method(self):
        org_user = self._get_org_user()
        reg_user = RegisteredUser(
            user=org_user.user,
            method="mobile_phone",
            is_verified=False,
            organization_id=org_user.organization_id,
        )
        reg_user.full_clean()
        reg_user.save()
        org_settings = OrganizationRadiusSettings.objects.get(
            organization=self._get_org()
        )
        org_settings.needs_identity_verification = True
        org_settings.save()
        with self.assertNumQueries(9):
            response = self._authorize_user(auth_header=self.auth_header)
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.data, _AUTH_TYPE_ACCEPT_RESPONSE)

    def _test_authorize_with_user_auth_helper(self, username, password):
        r = self._authorize_user(
            username=username, password=password, auth_header=self.auth_header
        )
        self.assertEqual(r.status_code, 200)
        self.assertEqual(r.data, _AUTH_TYPE_ACCEPT_RESPONSE)

    def test_authorize_user_with_email_as_username(self):
        user = self._create_user(
            username="tester",
            email="tester@gmail.com",
            phone_number="+237675679231",
            password="tester",
        )
        user1 = self._create_user(
            username="tester@gmail.com",
            email="tester1@gmail.com",
            phone_number="+237675679232",
            password="tester1",
        )
        self._create_org_user(organization=self._get_org(), user=user)
        self._create_org_user(organization=self._get_org(), user=user1)

        self._test_authorize_with_user_auth_helper(user.email, "tester")

    def test_authorize_user_with_phone_number_as_username(self):
        user = self._create_user(
            username="tester",
            email="tester@gmail.com",
            phone_number="+237675679231",
            password="tester",
        )
        user1 = self._create_user(
            username="+237675679231",
            email="tester1@gmail.com",
            phone_number="+237675679232",
            password="tester1",
        )
        self._create_org_user(organization=self._get_org(), user=user)
        self._create_org_user(organization=self._get_org(), user=user1)

        self._test_authorize_with_user_auth_helper(user.phone_number, "tester")

    def test_authorize_with_password_after_radius_token_expires(self):
        self.test_authorize_radius_token_200()
        self.assertFalse(RadiusToken.objects.get(user__username="tester").can_auth)
        response = self._authorize_user()
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.data, _AUTH_TYPE_ACCEPT_RESPONSE)

    @capture_any_output()
    def test_authorize_with_user_auth(self):
        user = self._create_user(
            username="tester2",
            email="tester2@gmail.com",
            phone_number="+237675679232",
            password="tester",
        )

        self._create_org_user(organization=self._get_org(), user=user)

        with self.subTest("Test authorize with username"):
            self._test_authorize_with_user_auth_helper(user.username, "tester")

        with self.subTest("Test authorize with email"):
            self._test_authorize_with_user_auth_helper(user.email, "tester")

        with self.subTest("Test authorize with phone_number"):
            self._test_authorize_with_user_auth_helper(user.phone_number, "tester")

        with self.subTest("Test authorization failure"):
            r = self._authorize_user(
                "thisuserdoesnotexist", "tester", auth_header=self.auth_header
            )
            self.assertEqual(r.status_code, 200)
            self.assertEqual(r.data, None)

    @capture_any_output()
    def test_authorize_without_user_auth(self):
        user = self._create_user(
            username="tester",
            email="tester@gmail.com",
            phone_number="+237675679231",
            password="tester",
        )
        self._create_org_user(organization=self._get_org(), user=user)
        with self.subTest("Test authorize with username"):
            self._test_authorize_with_user_auth_helper("tester", "tester")

        with self.subTest("Test authorize with email"):
            self._test_authorize_with_user_auth_helper("tester@gmail.com", "tester")

        with self.subTest("Test authorize with phone_number"):
            self._test_authorize_with_user_auth_helper("+237675679231", "tester")

        with self.subTest("Test authorization failure"):
            r = self._authorize_user("thisuserdoesnotexist", "tester")
            self.assertEqual(r.status_code, 403)
            self.assertEqual(
                r.data["detail"],
                (
                    "Radius token does not exist. Obtain a new radius token or provide "
                    "the organization UUID and API token."
                ),
            )

    def test_authorize_optional_fields(self):
        username = "tester"
        password = "tester"
        self._create_user(
            username=username,
            email="tester@gmail.com",
            password="password",
        )
        authorize_path = reverse("radius:authorize")
        payload = {"username": username, "password": password}
        with self.subTest("Test without called and calling station id"):
            response = self.client.post(
                authorize_path,
                payload,
                HTTP_AUTHORIZATION=self.auth_header,
                content_type="application/json",
            )
            self.assertEqual(response.status_code, 200)

        with self.subTest("Test with empty called and calling station id"):
            payload.update(
                {
                    "called_station_id": "",
                    "calling_station_id": "",
                }
            )
            response = self.client.post(
                authorize_path,
                payload,
                HTTP_AUTHORIZATION=self.auth_header,
                content_type="application/json",
            )
            self.assertEqual(response.status_code, 200)

        with self.subTest("Test with called and calling station id"):
            payload.update(
                {
                    "called_station_id": "00-11-22-33-44-55",
                    "calling_station_id": "66-55-44-33-22-11",
                }
            )
            response = self.client.post(
                authorize_path,
                payload,
                HTTP_AUTHORIZATION=self.auth_header,
                content_type="application/json",
            )
            self.assertEqual(response.status_code, 200)

    def test_user_auth_token_disposed_after_auth(self):
        self._get_org_user()
        rad_token = self._login_and_obtain_auth_token()
        # Success but disable radius_token for authorization
        response = self._authorize_user(password=rad_token)
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.data, _AUTH_TYPE_ACCEPT_RESPONSE)
        # Ensure cannot authorize with radius_token
        response = self._authorize_user(password=rad_token)
        self.assertEqual(response.status_code, 200)
        self.assertIsNone(response.data)
        # Ensure can authorize with password
        response = self._authorize_user()
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.data, _AUTH_TYPE_ACCEPT_RESPONSE)

    def test_user_auth_token_obtain_auth_token_renew(self):
        self._get_org_user()
        rad_token = self._login_and_obtain_auth_token()
        # Authorization works
        response = self._authorize_user(password=rad_token)
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.data, _AUTH_TYPE_ACCEPT_RESPONSE)
        # Renew and authorize again
        second_rad_token = self._login_and_obtain_auth_token()
        response = self._authorize_user(password=second_rad_token)
        self.assertEqual(response.data, _AUTH_TYPE_ACCEPT_RESPONSE)
        self.assertEqual(response.status_code, 200)
        self.assertNotEqual(rad_token, second_rad_token)


class TestMacAddressRoaming(AcctMixin, ApiTokenMixin, BaseTransactionTestCase):
    _test_email = "test@openwisp.org"

    def test_mac_addr_roaming_authorize_view(self):
        acct_post_data = self.acct_post_data
        acct_post_data["username"] = "tester"
        acct_post_data["calling_station_id"] = "00-11-22-33-44-55"
        self._get_org_user()
        self._login_and_obtain_auth_token()

        with self.subTest("Test user does not have an open session"):
            response = self._authorize_user(
                username=acct_post_data["calling_station_id"],
                password=acct_post_data["calling_station_id"],
            )
            self.assertEqual(response.status_code, 200)
            self.assertEqual(response.data, None)

        self._create_radius_accounting(**acct_post_data)

        with self.subTest("Test mac address roaming is disabled"):
            response = self._authorize_user(
                username=acct_post_data["calling_station_id"],
                password=acct_post_data["calling_station_id"],
            )
            self.assertEqual(response.status_code, 200)
            self.assertEqual(response.data, None)

        OrganizationRadiusSettings.objects.update(mac_addr_roaming_enabled=True)
        with self.subTest(
            "Test user has open session and mac address roaming is enabled"
        ):
            response = self._authorize_user(
                username=acct_post_data["calling_station_id"],
                password=acct_post_data["calling_station_id"],
            )
            self.assertEqual(response.status_code, 200)
            self.assertEqual(
                response.data,
                {
                    "control:Auth-Type": "Accept",
                    "Session-Timeout": 10539,
                    "CoovaChilli-Max-Total-Octets": 1487813647,
                },
            )
        OrganizationRadiusSettings.objects.update(mac_addr_roaming_enabled=False)

    def test_mac_addr_roaming_accounting_view(self):
        acct_post_data = self.acct_post_data
        acct_post_data["username"] = "tester"
        acct_post_data["calling_station_id"] = "00-11-22-33-44-55"
        payload = acct_post_data.copy()
        payload.update(
            {
                "unique_id": "119",
                "username": payload["calling_station_id"],
                "status_type": "Start",
                "nas_ip_address": "172.16.64.92",
                "called_station_id": "66:55:44:33:22:11:hostname",
            }
        )

        self._get_org_user()
        self._login_and_obtain_auth_token()

        with self.subTest("Test user does not have an open session"):
            response = response = self.client.post(
                self._acct_url,
                data=json.dumps(payload),
                content_type="application/json",
            )
            self.assertEqual(response.status_code, 200)
            self.assertEqual(response.data, None)

        self._create_radius_accounting(**acct_post_data)

        with self.subTest("Test mac address roaming is disabled"):
            response = response = self.client.post(
                self._acct_url,
                data=json.dumps(payload),
                content_type="application/json",
            )
            self.assertEqual(response.status_code, 200)
            self.assertEqual(response.data, None)

        OrganizationRadiusSettings.objects.update(mac_addr_roaming_enabled=True)
        with self.subTest(
            "Test user has open session and mac address roaming is enabled"
        ):
            response = response = self.client.post(
                self._acct_url,
                data=json.dumps(payload),
                content_type="application/json",
            )
            self.assertEqual(response.status_code, 201)
            self.assertEqual(
                response.data,
                None,
            )
            self.assertEqual(
                RadiusAccounting.objects.filter(username="tester").count(), 2
            )
            self.assertEqual(
                RadiusAccounting.objects.filter(
                    username="tester",
                    stop_time=None,
                    nas_ip_address=payload["nas_ip_address"],
                    called_station_id=payload["called_station_id"],
                ).count(),
                1,
            )
            self.assertEqual(
                RadiusAccounting.objects.filter(
                    username="tester",
                    stop_time__isnull=False,
                    nas_ip_address=acct_post_data["nas_ip_address"],
                    called_station_id=acct_post_data["called_station_id"],
                ).count(),
                1,
            )
        OrganizationRadiusSettings.objects.update(mac_addr_roaming_enabled=False)

    def test_emulate_roaming(self):
        """
        This tests emulates all the FreeRADIUS requests that are made
        when user is roaming.
        """
        self._get_org_user()
        OrganizationRadiusSettings.objects.update(mac_addr_roaming_enabled=True)

        rad_token = self._login_and_obtain_auth_token()
        # Authorize to the first AP with username and radius token
        response = self._authorize_user(password=rad_token)
        self.assertEqual(response.status_code, 200)
        self.assertEqual(
            response.data,
            {
                "control:Auth-Type": "Accept",
                "Session-Timeout": 10800,
                "CoovaChilli-Max-Total-Octets": 3000000000,
            },
        )
        # Start accounting session with first AP
        payload = self._acct_initial_data.copy()
        payload.update(
            {
                "username": "tester",
                "called_station_id": "11:22:33:44:55:66",
                "calling_station_id": "AA:BB:CC:DD:EE:FF",
                "status_type": "Start",
            }
        )
        response = self.client.post(
            self._acct_url,
            data=json.dumps(payload),
            content_type="application/json",
        )
        self.assertEqual(response.status_code, 201)
        self.assertEqual(
            RadiusAccounting.objects.filter(
                username="tester",
                stop_time=None,
                called_station_id=payload["called_station_id"],
                calling_station_id=payload["calling_station_id"],
            ).count(),
            1,
        )
        # The automatic closing of session uses the value of the
        # update_time field when closing old session.
        RadiusAccounting.objects.update(update_time=now())

        # User has moved to AP2 and the captive portal performs MAC auth
        response = self._authorize_user(
            username=payload["calling_station_id"],
            password=payload["calling_station_id"],
        )
        self.assertEqual(response.status_code, 200)
        # Start accounting session with the second AP
        payload.update(
            {
                "session_id": "73",
                "unique_id": "73",
                "called_station_id": "11:22:33:44:55:67",
                "username": payload["calling_station_id"],
            }
        )
        response = self.client.post(
            self._acct_url,
            data=json.dumps(payload),
            content_type="application/json",
        )
        self.assertEqual(RadiusAccounting.objects.filter(username="tester").count(), 2)
        self.assertEqual(
            RadiusAccounting.objects.filter(
                username="tester",
                stop_time=None,
                called_station_id=payload["called_station_id"],
                calling_station_id=payload["calling_station_id"],
            ).count(),
            1,
        )
        # Accounting session with the first AP is closed
        self.assertEqual(
            RadiusAccounting.objects.filter(
                username="tester",
                stop_time__isnull=True,
                called_station_id=payload["called_station_id"],
                calling_station_id="AA:BB:CC:DD:EE:FF",
            ).count(),
            1,
        )

    def test_mac_addr_roaming_only_disabled_org_session_returns_none(self):
        calling_station_id = "00-11-22-33-44-66"
        org2 = self._create_org(name="org2", slug="org2")
        OrganizationRadiusSettings.objects.create(
            organization=org2, mac_addr_roaming_enabled=True
        )
        org2.is_active = False
        org2.save()
        disabled_org_session = self.acct_post_data
        disabled_org_session.update(
            username="tester",
            calling_station_id=calling_station_id,
            organization=org2,
        )
        self._create_radius_accounting(**disabled_org_session)
        response = self._authorize_user(
            username=calling_station_id, password=calling_station_id
        )
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.data, None)

    def test_mac_addr_roaming_uses_active_org_session(self):
        calling_station_id = "00-11-22-33-44-77"
        self._get_org_user()
        self._login_and_obtain_auth_token()
        self.default_org.radius_settings.mac_addr_roaming_enabled = True
        self.default_org.radius_settings.save()
        active_session = self.acct_post_data
        active_session.update(
            username="tester",
            calling_station_id=calling_station_id,
            unique_id="active-org-session",
            start_time=now() - timedelta(minutes=1),
        )
        self._create_radius_accounting(**active_session)
        disabled_org = self._create_org(name="disabled-org", slug="disabled-org")
        OrganizationRadiusSettings.objects.create(
            organization=disabled_org, mac_addr_roaming_enabled=True
        )
        disabled_org.is_active = False
        disabled_org.save()
        disabled_session = self.acct_post_data
        disabled_session.update(
            username="disabled-user",
            calling_station_id=calling_station_id,
            organization=disabled_org,
            unique_id="disabled-org-session",
            start_time=now(),
        )
        self._create_radius_accounting(**disabled_session)

        response = self._authorize_user(
            username=calling_station_id, password=calling_station_id
        )

        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.data["control:Auth-Type"], "Accept")


class TestApiReject(ApiTokenMixin, BaseTestCase):
    @classmethod
    def setUpClass(cls):
        app_settings.API_AUTHORIZE_REJECT = True

    @classmethod
    def tearDownClass(cls):
        app_settings.API_AUTHORIZE_REJECT = False

    def test_disabled_user_login(self):
        User.objects.create_user(username="barbar", password="molly", is_active=False)
        response = self.client.post(
            reverse("radius:authorize"),
            {"username": "barbar", "password": "molly"},
            HTTP_AUTHORIZATION=self.auth_header,
        )
        self.assertEqual(response.status_code, 401)
        self.assertEqual(response.data, _AUTH_TYPE_REJECT_RESPONSE)

    def test_authorize_401(self):
        response = self.client.post(
            reverse("radius:authorize"),
            {"username": "baldo", "password": "ugo"},
            HTTP_AUTHORIZATION=self.auth_header,
        )
        self.assertEqual(response.status_code, 401)
        self.assertEqual(response.data, _AUTH_TYPE_REJECT_RESPONSE)

    def test_authorize_disabled_org_401(self):
        self._get_org_user()
        with self.captureOnCommitCallbacks(execute=True):
            self.default_org.is_active = False
            self.default_org.save()
        response = self.client.post(
            reverse("radius:authorize"),
            {"username": "tester", "password": "tester"},
            HTTP_AUTHORIZATION=self.auth_header,
        )
        self.assertEqual(response.status_code, 401)
        self.assertEqual(response.data, _AUTH_TYPE_REJECT_RESPONSE)


class TestAutoGroupname(ApiTokenMixin, BaseTestCase):
    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        app_settings.API_ACCOUNTING_AUTO_GROUP = True

    def test_automatic_groupname_account_enabled(self):
        user = User.objects.create_superuser(
            username="username1", email="admin@admin.com", password="qwertyuiop"
        )
        usergroup1 = self._create_radius_usergroup(
            groupname="group1",
            priority=2,
            username="testgroup1",
            group=self._create_radius_group(name="group1"),
        )
        usergroup2 = self._create_radius_usergroup(
            groupname="group2",
            priority=1,
            username="testgroup2",
            group=self._create_radius_group(name="group2"),
        )
        user.radiususergroup_set.set([usergroup1, usergroup2])
        self.client.post(
            f"{reverse('radius:accounting')}{self.token_querystring}",
            {
                "status_type": "Start",
                "session_time": "",
                "input_octets": "",
                "output_octets": "",
                "nas_ip_address": "127.0.0.1",
                "session_id": "48484",
                "unique_id": "1515151",
                "username": "username1",
            },
        )
        accounting_created = RadiusAccounting.objects.get(username="username1")
        self.assertEqual(accounting_created.groupname, "test-org-group2")
        user.delete()

    def test_multiple_radius_group_with_different_org_and_priority(self):
        user = User.objects.create_superuser(
            username="username1", email="admin@admin.com", password="qwertyuiop"
        )
        organizations = Organization.objects.all()
        usergroup1 = self._create_radius_usergroup(
            groupname="group1",
            priority=1,
            username="testgroup1",
            group=self._create_radius_group(
                name="group1", organization=organizations.first()
            ),
        )
        usergroup2 = self._create_radius_usergroup(
            groupname="group2",
            priority=2,
            username="testgroup2",
            group=self._create_radius_group(
                name="group2", organization=organizations.last()
            ),
        )
        user.radiususergroup_set.set([usergroup1, usergroup2])
        self.client.post(
            f"{reverse('radius:accounting')}{self.token_querystring}",
            {
                "status_type": "Start",
                "session_time": "",
                "input_octets": "",
                "output_octets": "",
                "nas_ip_address": "127.0.0.1",
                "session_id": "48484",
                "unique_id": "1515151",
                "username": "username1",
            },
        )
        accounting_created = RadiusAccounting.objects.get(username="username1")
        self.assertEqual(accounting_created.groupname, "test-org-group2")
        user.delete()

    @mock.patch("openwisp_radius.api.serializers.logging")
    def test_mac_authentication_with_no_logging(self, logger):
        username = "5c:7d:c1:72:a7:3b"
        self.client.post(
            f"{reverse('radius:accounting')}{self.token_querystring}",
            {
                "status_type": "Start",
                "session_time": "",
                "input_octets": "",
                "output_octets": "",
                "nas_ip_address": "127.0.0.1",
                "session_id": "48484",
                "unique_id": "1515151",
                "username": username,
                "calling_station_id": username,
            },
        )
        logger.warning.assert_not_called()
        accounting_created = RadiusAccounting.objects.get(username=username)
        self.assertEqual(accounting_created.groupname, None)


class TestAutoGroupnameDisabled(ApiTokenMixin, BaseTestCase):
    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        app_settings.API_ACCOUNTING_AUTO_GROUP = False

    def test_account_creation_api_automatic_groupname_disabled(self):
        user = User.objects.create_superuser(
            username="username1", email="admin@admin.com", password="qwertyuiop"
        )
        usergroup1 = self._create_radius_usergroup(
            groupname="group1", priority=2, username="testgroup1"
        )
        usergroup2 = self._create_radius_usergroup(
            groupname="group2", priority=1, username="testgroup2"
        )
        user.radiususergroup_set.set([usergroup1, usergroup2])
        url = f"{reverse('radius:accounting')}{self.token_querystring}"
        self.client.post(
            url,
            {
                "status_type": "Start",
                "session_time": "",
                "input_octets": "",
                "output_octets": "",
                "nas_ip_address": "127.0.0.1",
                "session_id": "48484",
                "unique_id": "1515151",
                "username": "username1",
            },
        )
        accounting_created = RadiusAccounting.objects.get(username="username1")
        self.assertIsNone(accounting_created.groupname)
        user.delete()


class TestClientIpApiMixin(object):
    freeradius_hosts_path = "openwisp_radius.settings.FREERADIUS_ALLOWED_HOSTS"
    fail_msg = (
        "Request rejected: Client IP address (127.0.0.1) is not in "
        "the list of IP addresses allowed to consume the freeradius API."
    )

    def setUp(self):
        super().setUp()
        self._get_org_user()
        self.params = {"username": "tester", "password": "tester"}
        self.client.post(
            reverse("radius:user_auth_token", args=[self._get_org().slug]), self.params
        )


class TestClientIpApi(TestClientIpApiMixin, ApiTokenMixin, BaseTestCase):
    def test_rt_cache_authorize_different_organization(self):
        """
        Ensure the rt cache is updated when the user
        authenticates to a different organization
        """
        orguser = self._get_org_user()
        rad_token = self._login_and_obtain_auth_token()
        self._authorize_user(password=rad_token)
        self.assertEqual(
            cache.get(f"rt-{orguser.user.username}"), str(orguser.organization_id)
        )
        org2 = Organization.objects.get(slug="default")
        ou = OrganizationUser(organization=org2, user=orguser.user)
        ou.full_clean()
        ou.save()
        rad_token = self._login_and_obtain_auth_token(organization=org2)
        rt = RadiusToken.objects.get(key=rad_token)
        self.assertEqual(rt.organization, org2)
        self._authorize_user(password=rad_token)
        self.assertEqual(cache.get(f"rt-{orguser.user.username}"), str(org2.id))

    @capture_any_output()
    def test_ip_from_setting_invalid(self):
        org = self._get_org()
        cache.delete(f"ip-{org.pk}")
        test_fail_msg = (
            "Request rejected: (localhost) in organization settings or "
            "settings.py is not a valid IP address. Please contact administrator."
        )
        with (
            mock.patch(
                "openwisp_radius.settings.FREERADIUS_ALLOWED_HOSTS", ["localhost"]
            ),
            mock.patch.object(
                OrganizationRadiusSettings._meta.get_field("freeradius_allowed_hosts"),
                "from_db_value",
                return_value="localhost",
            ),
        ):
            response = self.client.post(reverse("radius:authorize"), self.params)
        self.assertEqual(response.status_code, 403)
        self.assertEqual(response.data["detail"], test_fail_msg)

    @capture_any_output()
    def test_ip_from_radsetting_invalid(self):
        test_fail_msg = (
            "Request rejected: (127.0.0.500) in organization settings or "
            "settings.py is not a valid IP address. Please contact administrator."
        )
        radsetting = OrganizationRadiusSettings.objects.get(
            organization=self._get_org()
        )
        radsetting.freeradius_allowed_hosts = "127.0.0.500"
        radsetting.save()
        with mock.patch(self.freeradius_hosts_path, []):
            response = self.client.post(reverse("radius:authorize"), self.params)
        self.assertEqual(response.status_code, 403)
        self.assertEqual(response.data["detail"], test_fail_msg)

    def test_forwarded_for_header_ignored(self):
        allowed_ip = "192.0.2.10"
        radsetting = OrganizationRadiusSettings.objects.get(
            organization=self._get_org()
        )
        radsetting.freeradius_allowed_hosts = allowed_ip
        radsetting.save()
        session = self._create_radius_accounting(
            unique_id="75058e50",
            session_id="35000006",
            nas_ip_address="172.16.64.91",
            username="tester",
            called_station_id="AA-BB-CC-DD-EE-FF",
        )
        fail_msg = self.fail_msg.replace("127.0.0.1", "203.0.113.1")

        with mock.patch(self.freeradius_hosts_path, [allowed_ip]):
            with self.subTest("spoofed allowed address cannot authorize"):
                response = self.client.post(
                    reverse("radius:authorize"),
                    self.params,
                    REMOTE_ADDR="203.0.113.1",
                    HTTP_X_FORWARDED_FOR=allowed_ip,
                )
                self.assertEqual(response.status_code, 403)
                self.assertEqual(response.data["detail"], fail_msg)

            with self.subTest("spoofed allowed address cannot send Accounting-On"):
                response = self.client.post(
                    reverse("radius:accounting"),
                    {
                        "status_type": "Accounting-On",
                        "session_id": "c2bc87808f568e3c",
                        "unique_id": "2d124bdc1d269430629970d5f0bb7113",
                        "nas_ip_address": "192.168.0.4",
                        "called_station_id": "AA-BB-CC-DD-EE-FF",
                    },
                    REMOTE_ADDR="203.0.113.1",
                    HTTP_X_FORWARDED_FOR=allowed_ip,
                )
                self.assertEqual(response.status_code, 403)
                self.assertEqual(response.data["detail"], fail_msg)
                session.refresh_from_db()
                self.assertIsNone(
                    session.stop_time, "the open session was closed by the request"
                )

            with self.subTest("forwarded header does not replace allowed address"):
                response = self.client.post(
                    reverse("radius:authorize"),
                    self.params,
                    REMOTE_ADDR=allowed_ip,
                    HTTP_X_FORWARDED_FOR="203.0.113.1",
                )
                self.assertEqual(response.status_code, 200)
                self.assertEqual(response.data["control:Auth-Type"], "Accept")

    def test_client_ip_validation(self):
        radsetting = OrganizationRadiusSettings.objects.get(
            organization=self._get_org()
        )
        radsetting.freeradius_allowed_hosts = "192.0.2.10"
        radsetting.save()

        with self.subTest("IPv4-mapped IPv6 address is accepted"):
            response = self.client.post(
                reverse("radius:authorize"),
                self.params,
                REMOTE_ADDR="::ffff:192.0.2.10",
            )
            self.assertEqual(response.status_code, 200)
            self.assertEqual(response.data["control:Auth-Type"], "Accept")

        with self.subTest("empty address is rejected"):
            response = self.client.post(
                reverse("radius:authorize"), self.params, REMOTE_ADDR=""
            )
            self.assertEqual(response.status_code, 403)
            self.assertEqual(
                response.data["detail"],
                "Request rejected: Client IP address () is not a valid IP address.",
            )


class TestTransactionClientIpApi(
    TestClientIpApiMixin, ApiTokenMixin, BaseTransactionTestCase
):
    def test_cache(self):
        def authorize_and_assert(numOfQueries, ip_list):
            with self.assertNumQueries(numOfQueries):
                response = self.client.post(reverse("radius:authorize"), self.params)
            self.assertEqual(response.status_code, 200)
            self.assertEqual(response.data, _AUTH_TYPE_ACCEPT_RESPONSE)
            self.assertEqual(cache.get(f"ip-{org.pk}"), ip_list)

        cache.clear()
        org = self._get_org()
        self.assertEqual(cache.get(f"ip-{org.pk}"), None)
        with self.subTest("Without Cache"):
            authorize_and_assert(11, ["127.0.0.1"])
        with self.subTest("With Cache"):
            authorize_and_assert(8, ["127.0.0.1"])
        with self.subTest("Organization Settings Updated"):
            radsetting = OrganizationRadiusSettings.objects.get(organization=org)
            radsetting.freeradius_allowed_hosts = "127.0.0.1,192.0.2.0"
            radsetting.save()
            authorize_and_assert(8, ["127.0.0.1", "192.0.2.0"])
        with self.subTest("Cache Deleted"):
            cache.clear()
            authorize_and_assert(11, ["127.0.0.1", "192.0.2.0"])

    def test_ip_from_radsetting_valid(self):
        with mock.patch(self.freeradius_hosts_path, []):
            radsetting = OrganizationRadiusSettings.objects.get(
                organization=self._get_org()
            )
        radsetting.freeradius_allowed_hosts = "127.0.0.1"
        radsetting.save()
        response = self.client.post(reverse("radius:authorize"), self.params)
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.data, _AUTH_TYPE_ACCEPT_RESPONSE)

    def test_ip_from_setting_valid(self):
        response = self.client.post(reverse("radius:authorize"), self.params)
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.data, _AUTH_TYPE_ACCEPT_RESPONSE)

    @capture_any_output()
    def test_ip_from_radsetting_not_exist(self):
        org2 = self._create_org(**{"name": "test", "slug": "test"})
        user = self._create_user(username="org2-tester", email="tester@org2.com")
        self._create_org_user(**{"organization": org2, "user": user})
        params = self.params.copy()
        params["username"] = "org2-tester"
        response = self.client.post(
            reverse("radius:user_auth_token", args=[org2.slug]), params
        )
        self.assertEqual(response.status_code, 200)
        with self.subTest("FREERADIUS_ALLOWED_HOSTS is 127.0.0.1"):
            response = self.client.post(reverse("radius:authorize"), params)
            self.assertEqual(response.status_code, 200)
            self.assertEqual(response.data, _AUTH_TYPE_ACCEPT_RESPONSE)
        with self.subTest("Empty Settings"), mock.patch(self.freeradius_hosts_path, []):
            response = self.client.post(reverse("radius:authorize"), params)
            self.assertEqual(response.status_code, 403)
            self.assertEqual(response.data["detail"], self.fail_msg)


class TestOgranizationRadiusSettings(ApiTokenMixin, BaseTestCase):
    def setUp(self):
        cache.clear()
        self.org = self._create_org(**{"name": "test", "slug": "test"})

    def test_string_representation(self):
        rad = OrganizationRadiusSettings.objects.create(organization=self.org)
        self.assertEqual(str(rad), rad.organization.name)

    def test_default_token(self):
        rad = OrganizationRadiusSettings.objects.create(organization=self.org)
        self.assertEqual(32, len(rad.token))

    def test_bad_token(self):
        try:
            rad = OrganizationRadiusSettings(
                token="bad.t.o.k.e.n", organization=self.org
            )
            rad.full_clean()
        except ValidationError as e:
            self.assertEqual(
                e.message_dict["token"][0],
                "This value must not contain spaces, dots or slashes.",
            )

    def test_cache(self):
        rad = OrganizationRadiusSettings.objects.create(
            token="12345", organization=self.org
        )
        self._get_org_user()
        token_querystring = f"?token={rad.token}&uuid={str(self.org.pk)}"
        post_url = f"{reverse('radius:authorize')}{token_querystring}"
        # Clear cache before sending request
        cache.clear()
        self.client.post(post_url, {"username": "tester", "password": "tester"})
        with self.subTest("Cache & token match"):
            self.assertEqual(rad.token, cache.get(rad.organization.pk))
        with self.subTest("Force changed corrupt cache returns 403"):
            cache.set(rad.organization.pk, "wrong-value")
            response = self.client.post(
                post_url, {"username": "tester", "password": "tester"}
            )
            self.assertEqual(response.status_code, 403)
        with self.subTest("Updated cache with radius setting token"):
            rad.token = "1234567"
            rad.save()
            self.assertEqual(rad.token, cache.get(rad.organization.pk))
        with self.subTest("Cache Miss: radius settings deleted"):
            rad.delete()
            self.assertEqual(None, cache.get(rad.organization.pk))

    def test_no_org_radius_setting(self):
        self._get_org_user()
        token_querystring = f"?token=12345&uuid={str(self.org.pk)}"
        post_url = f"{reverse('radius:authorize')}{token_querystring}"
        r = self.client.post(post_url, {"username": "tester", "password": "tester"})
        self.assertEqual(r.status_code, 403)
        self.assertEqual(r.data, {"detail": "Token authentication failed"})

    def test_uuid_in_cache(self):
        rad = OrganizationRadiusSettings.objects.create(
            token="12345", organization=self.org
        )
        cache.set("uuid", str(self.org.pk), 30)
        self._get_org_user()
        token_querystring = f"?token={rad.token}&uuid={str(self.org.pk)}"
        post_url = f"{reverse('radius:authorize')}{token_querystring}"
        r = self.client.post(post_url, {"username": "tester", "password": "tester"})
        self.assertEqual(r.status_code, 200)

    def test_default_organisation_radius_settings(self):
        org = self._get_org()
        self.assertTrue(hasattr(org, "radius_settings"))
        self.assertIsInstance(org.radius_settings, OrganizationRadiusSettings)

    def test_sms_phone_required(self):
        radius_settings = OrganizationRadiusSettings(
            organization=self.org, sms_verification=True, sms_sender=""
        )
        try:
            radius_settings.full_clean()
        except ValidationError as e:
            self.assertIn("sms_sender", e.message_dict)
        else:
            self.fail("ValidationError not raised")


del BaseTestCase
del BaseTransactionTestCase
