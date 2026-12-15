import uuid
from unittest import mock
from urllib.parse import urlparse

from django.contrib.auth import get_user_model
from django.core.cache import cache
from django.test import Client, TestCase
from django.urls import reverse

from openwisp_radius.utils import load_model
from openwisp_users.tests.utils import TestOrganizationMixin
from openwisp_utils.tests import capture_any_output

RadiusAccounting = load_model("RadiusAccounting")
RadiusToken = load_model("RadiusToken")
User = get_user_model()


def mock_post_request(url, data, timeout, *args, **kwargs):
    client = Client()
    url = urlparse(url).path
    assert url == reverse("radius:accounting")
    client.post(url, data=data, content_type="application/json")


class TestIntegrations(TestOrganizationMixin, TestCase):
    def test_swagger_api_docs(self):
        admin = self._get_admin()
        self.client.force_login(admin)
        response = self.client.get(reverse("schema-swagger-ui"), {"format": "openapi"})
        self.assertEqual(response.status_code, 200)
        schema = response.json()
        response_schema = schema["paths"]["/radius/batch/{id}/"]["get"]["responses"][
            "200"
        ]["schema"]
        self.assertEqual(
            response_schema["$ref"], "#/definitions/RadiusBatchDetailResponse"
        )
        users_schema = schema["definitions"]["RadiusBatchDetailResponse"]["properties"][
            "users"
        ]
        self.assertEqual(
            users_schema["$ref"], "#/definitions/BatchUserPaginationResponse"
        )

    def _create_rad_token(self):
        user = self._get_user()
        org = self._get_org()
        radius_token = RadiusToken.objects.filter(user=user, organization=org).first()
        if not radius_token:
            radius_token = RadiusToken.objects.create(user=user, organization=org)
        return radius_token

    @capture_any_output()
    @mock.patch("openwisp2.views.requests.post", mock_post_request)
    def test_captive_portal_login_mock(self, *args, **kwargs):
        url = reverse("captive_portal_login_mock")
        radius_token, ra = (None, None)

        with self.subTest("no action to perform, ensure no error"):
            response = self.client.post(url)
            self.assertEqual(response.status_code, 200)
            self.assertEqual(RadiusAccounting.objects.count(), 0)
            self.assertEqual(RadiusToken.objects.count(), 0)

        with self.subTest("radius token matches, session is created"):
            user = self._get_user()
            radius_token = self._create_rad_token()
            response = self.client.post(url, {"auth_pass": radius_token.key})
            self.assertEqual(response.status_code, 200)
            self.assertEqual(RadiusToken.objects.count(), 1)
            self.assertEqual(RadiusAccounting.objects.count(), 1)
            ra = RadiusAccounting.objects.first()
            self.assertIsNone(ra.stop_time)
            self.assertEqual(ra.username, user.username)

        with self.subTest("top-level window redirects to redirurl"):
            response = self.client.post(
                url,
                {"redirurl": "http://localhost:8080/default/status"},
                HTTP_SEC_FETCH_DEST="document",
            )
            self.assertEqual(response.status_code, 302)
            self.assertEqual(response.url, "http://localhost:8080/default/status")

        with self.subTest("iframe does not redirect"):
            response = self.client.post(
                url,
                {"redirurl": "http://localhost:8080/default/status"},
                HTTP_SEC_FETCH_DEST="iframe",
            )
            self.assertEqual(response.status_code, 200)
            self.assertEqual(response.content, b"logged in")

        with self.subTest("iframe ignores malformed redirurl"):
            response = self.client.post(
                url,
                {"redirurl": "http://[::1"},
                HTTP_SEC_FETCH_DEST="iframe",
            )
            self.assertEqual(response.status_code, 200)
            self.assertEqual(response.content, b"logged in")

        with self.subTest("malformed top-level redirurl uses text response"):
            response = self.client.post(
                url,
                {"redirurl": "http://[::1"},
                HTTP_SEC_FETCH_DEST="document",
            )
            self.assertEqual(response.status_code, 200)
            self.assertEqual(response.content, b"logged in")

        with self.subTest("unsafe redirurl is ignored"):
            for redirurl in ["javascript:alert(1)", "/default/status", "//evil.com"]:
                response = self.client.post(
                    url, {"redirurl": redirurl}, HTTP_SEC_FETCH_DEST="document"
                )
                self.assertEqual(response.status_code, 200, redirurl)
                self.assertEqual(response.content, b"logged in")

        cache.delete(f"rt-{radius_token.user.username}")

    @capture_any_output()
    @mock.patch("openwisp2.views.requests.post", mock_post_request)
    def test_captive_portal_logout_mock(self, *args, **kwargs):
        url = reverse("captive_portal_logout_mock")

        with self.subTest("no action to perform, ensure no error"):
            response = self.client.post(url)
            self.assertEqual(response.status_code, 200)
            response = self.client.post(url, {"logout_id": "123"})
            self.assertEqual(response.status_code, 200)
            self.assertEqual(response.content, b"logged out in")

        with self.subTest("top-level window redirects to redirurl"):
            response = self.client.post(
                url,
                {"redirurl": "https://localhost:8080/default/login"},
                HTTP_SEC_FETCH_DEST="document",
            )
            self.assertEqual(response.status_code, 302)
            self.assertEqual(response.url, "https://localhost:8080/default/login")

        with self.subTest("unsafe redirurl is ignored"):
            response = self.client.post(
                url, {"redirurl": "javascript:alert(1)"}, HTTP_SEC_FETCH_DEST="document"
            )
            self.assertEqual(response.status_code, 200)
            self.assertEqual(response.content, b"logged out in")

        with self.subTest("iframe ignores malformed redirurl"):
            response = self.client.post(
                url,
                {"redirurl": "http://[::1"},
                HTTP_SEC_FETCH_DEST="iframe",
            )
            self.assertEqual(response.status_code, 200)
            self.assertEqual(response.content, b"logged out in")

        with self.subTest("malformed top-level redirurl uses text response"):
            response = self.client.post(
                url,
                {"redirurl": "http://[::1"},
                HTTP_SEC_FETCH_DEST="document",
            )
            self.assertEqual(response.status_code, 200)
            self.assertEqual(response.content, b"logged out in")

        radius_token = self._create_rad_token()
        user = radius_token.user
        user.username = "tester1"
        user.save()
        id_ = uuid.uuid4().hex
        ra = RadiusAccounting(
            username=radius_token.user.username,
            organization_id=radius_token.organization_id,
            unique_id=id_,
            session_id=id_,
            nas_ip_address="127.0.0.1",
        )
        ra.full_clean()
        ra.save()
        with self.subTest("logout_id matches, RadiusAccounting closed"):
            assert radius_token
            assert ra
            response = self.client.post(url, {"logout_id": id_})
            self.assertEqual(response.status_code, 200)
            self.assertEqual(RadiusToken.objects.count(), 1)
            self.assertEqual(RadiusAccounting.objects.count(), 1)
            ra.refresh_from_db()
            self.assertIsNotNone(ra.stop_time)
            self.assertEqual(ra.terminate_cause, "User-Request")
        cache.delete(f"rt-{radius_token.user.username}")
