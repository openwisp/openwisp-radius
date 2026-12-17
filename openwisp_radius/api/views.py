import logging

import swapper
from allauth.account.utils import user_pk_to_url_str
from dj_rest_auth import app_settings as rest_auth_settings
from dj_rest_auth.registration.views import RegisterView as BaseRegisterView
from django.contrib.auth import get_user_model
from django.contrib.sites.shortcuts import get_current_site
from django.core.cache import cache
from django.core.exceptions import PermissionDenied as DjangoPermissionDenied
from django.core.exceptions import ValidationError
from django.db import IntegrityError, transaction
from django.db.models import Q
from django.http import Http404, HttpResponse
from django.utils import timezone
from django.utils.decorators import method_decorator
from django.utils.translation import gettext_lazy as _
from django.utils.translation.trans_real import get_language_from_request
from django.views.decorators.csrf import csrf_exempt
from django_filters import rest_framework as filters
from django_filters.rest_framework import CharFilter, DjangoFilterBackend
from drf_yasg.utils import no_body, swagger_auto_schema
from rest_framework import serializers, status
from rest_framework.authentication import SessionAuthentication
from rest_framework.authtoken.models import Token as UserToken
from rest_framework.authtoken.views import ObtainAuthToken as BaseObtainAuthToken
from rest_framework.exceptions import APIException, NotFound, PermissionDenied
from rest_framework.filters import SearchFilter
from rest_framework.generics import (
    CreateAPIView,
    GenericAPIView,
    ListAPIView,
    ListCreateAPIView,
    RetrieveAPIView,
    RetrieveDestroyAPIView,
    RetrieveUpdateDestroyAPIView,
    get_object_or_404,
)
from rest_framework.permissions import IsAdminUser, IsAuthenticated
from rest_framework.response import Response
from rest_framework.settings import api_settings as drf_api_settings
from rest_framework.throttling import (  # get_ident method
    BaseThrottle,
    ScopedRateThrottle,
)

from openwisp_radius.api.serializers import RadiusUserSerializer
from openwisp_users.api.authentication import BearerAuthentication, SesameAuthentication
from openwisp_users.api.filters import OrganizationManagedFilter
from openwisp_users.api.mixins import (
    FilterByOrganizationManaged,
    FilterByParentManaged,
    ProtectedAPIMixin,
)
from openwisp_users.api.permissions import DjangoModelPermissions, IsOrganizationManager
from openwisp_users.api.views import ChangePasswordView as BasePasswordChangeView
from openwisp_users.api.views import (
    PasswordResetConfirmView as BasePasswordResetConfirmView,
)
from openwisp_users.api.views import PasswordResetView as BasePasswordResetView
from openwisp_users.auth import create_auth_token, is_password_based_user
from openwisp_users.backends import UsersAuthenticationBackend
from openwisp_utils.api.pagination import OpenWispPagination

from .. import settings as app_settings
from ..exceptions import (
    BatchProcessingError,
    PhoneTokenException,
    SmsAttemptCooldownException,
    UserAlreadyVerified,
)
from ..utils import (
    generate_pdf,
    get_client_ip,
    get_organization_radius_settings,
    load_model,
)
from . import freeradius_views
from .freeradius_views import AccountingFilter, AccountingViewPagination
from .permissions import (
    IsOrganizationActive,
    IsRegistrationEnabled,
    IsSmsVerificationEnabled,
)
from .serializers import (
    AuthTokenSerializer,
    BatchUserSerializer,
    ChangePhoneNumberSerializer,
    RadiusAccountingSerializer,
    RadiusBatchReadSerializer,
    RadiusBatchSerializer,
    RadiusGroupSerializer,
    RadiusUserGroupSerializer,
    UpdateRegisteredUserMethodSerializer,
    UserRadiusUsageSerializer,
    ValidatePhoneTokenSerializer,
)
from .swagger import (
    BatchDetailResponse,
    ObtainTokenRequest,
    ObtainTokenResponse,
    RegisterResponse,
)
from .utils import ErrorDictMixin, IDVerificationHelper

authorize = freeradius_views.authorize
postauth = freeradius_views.postauth
accounting = freeradius_views.accounting

_TOKEN_AUTH_FAILED = _("Token authentication failed")
renew_required = app_settings.DISPOSABLE_RADIUS_USER_TOKEN
logger = logging.getLogger(__name__)

# Keep password-reset endpoints protected by the "others" scope without
# dropping global DRF throttles.
PASSWORD_RESET_THROTTLE_CLASSES = tuple(
    dict.fromkeys((*drf_api_settings.DEFAULT_THROTTLE_CLASSES, ScopedRateThrottle))
)

User = get_user_model()
Organization = swapper.load_model("openwisp_users", "Organization")
OrganizationUser = swapper.load_model("openwisp_users", "OrganizationUser")
PhoneToken = load_model("PhoneToken")
RegisteredUser = load_model("RegisteredUser")
RadiusAccounting = load_model("RadiusAccounting")
RadiusToken = load_model("RadiusToken")
RadiusBatch = load_model("RadiusBatch")
RadiusUserGroup = load_model("RadiusUserGroup")
RadiusGroup = load_model("RadiusGroup")
RadiusGroupCheck = load_model("RadiusGroupCheck")
auth_backend = UsersAuthenticationBackend()


class ThrottledAPIMixin(object):
    throttle_scope = "others"


class RadiusBatchFilter(OrganizationManagedFilter, filters.FilterSet):
    class Meta(OrganizationManagedFilter.Meta):
        model = RadiusBatch
        fields = [*OrganizationManagedFilter.Meta.fields, "strategy"]


@method_decorator(
    name="get",
    decorator=swagger_auto_schema(
        operation_description="""
        Returns a list of batch user creation operations for the
        organizations managed by the user.
        """,
    ),
)
@method_decorator(
    name="post",
    decorator=swagger_auto_schema(
        operation_description="""
        **Requires the user auth token (Bearer Token).**
        Allows organization administrators to create
        a batch of users using a csv file or generate users
        with a given prefix.
        """,
        request_body=RadiusBatchSerializer,
        responses={201: RadiusBatchSerializer, 202: RadiusBatchSerializer},
    ),
)
class BatchView(ThrottledAPIMixin, FilterByOrganizationManaged, ListCreateAPIView):
    authentication_classes = (BearerAuthentication, SessionAuthentication)
    permission_classes = (IsAdminUser, DjangoModelPermissions)
    queryset = RadiusBatch.objects.select_related("organization").order_by("-created")
    serializer_class = RadiusBatchSerializer
    read_serializer_class = RadiusBatchReadSerializer
    filterset_class = RadiusBatchFilter
    filter_backends = [DjangoFilterBackend, SearchFilter]
    search_fields = ["name"]
    pagination_class = OpenWispPagination
    pagination_page_size = 20

    def get_serializer_class(self):
        if self.request.method == "GET":
            return self.read_serializer_class
        return super().get_serializer_class()

    def post(self, request, *args, **kwargs):
        serializer = self.get_serializer(data=request.data)
        if serializer.is_valid():
            valid_data = serializer.validated_data.copy()
            num_of_users = valid_data.get("number_of_users", 0)
            batch = serializer.save()
            is_async = batch.schedule_processing(number_of_users=num_of_users)
            batch.refresh_from_db()
            response_serializer = self.get_serializer(batch)
            status_code = (
                status.HTTP_202_ACCEPTED if is_async else status.HTTP_201_CREATED
            )
            return Response(response_serializer.data, status=status_code)
        return Response(serializer.errors, status=status.HTTP_400_BAD_REQUEST)


batch = BatchView.as_view()


class DispatchOrgMixin(object):
    allow_disabled_organization_writes = False

    def dispatch(self, *args, **kwargs):
        try:
            self.organization = Organization.objects.select_related(
                "radius_settings"
            ).get(slug=kwargs["slug"])
        except Organization.DoesNotExist:
            raise Http404("No Organization matches the given query.")
        return super().dispatch(*args, **kwargs)

    def get_permissions(self):
        return super().get_permissions() + [IsOrganizationActive()]

    def validate_membership(self, user):
        if not (user.is_superuser or user.is_member(self.organization)):
            message = _(
                "The user {username} is not member of organization {organization}."
            ).format(username=user.username, organization=self.organization.name)
            logger.info(message)
            raise serializers.ValidationError({"non_field_errors": [message]})


class DownloadRadiusBatchPdfView(ThrottledAPIMixin, DispatchOrgMixin, RetrieveAPIView):
    authentication_classes = (BearerAuthentication, SessionAuthentication)
    permission_classes = (
        IsOrganizationManager,
        IsAdminUser,
        DjangoModelPermissions,
    )
    queryset = RadiusBatch.objects.all()

    @swagger_auto_schema(responses={200: "(File Byte Stream)"})
    def get(self, request, *args, **kwargs):
        radbatch = self.get_object()
        if radbatch.strategy == "prefix":
            pdf = generate_pdf(radbatch.pk)
            response = HttpResponse(content_type="application/pdf")
            response["Content-Disposition"] = (
                f'attachment; filename="{radbatch.name}.pdf"'
            )
            response.write(pdf)
            return response
        else:
            message = _("Only available for users created with prefix strategy")
            raise NotFound(message)


download_rad_batch_pdf = DownloadRadiusBatchPdfView.as_view()


class Conflict(APIException):
    status_code = status.HTTP_409_CONFLICT
    default_detail = _("Conflict.")
    default_code = "conflict"


@method_decorator(
    name="get",
    decorator=swagger_auto_schema(
        operation_description="""
        Returns a batch user creation operation by its UUID.
        """,
        responses={200: BatchDetailResponse},
    ),
)
@method_decorator(
    name="delete",
    decorator=swagger_auto_schema(
        operation_description="""
        Deletes a batch user creation operation and its associated users.
        Cannot delete a batch while it is being processed.
        """,
        responses={204: "No Content", 409: "Conflict"},
    ),
)
class BatchDetailView(
    ProtectedAPIMixin, FilterByOrganizationManaged, RetrieveDestroyAPIView
):
    authentication_classes = (BearerAuthentication, SessionAuthentication)
    permission_classes = (IsAdminUser, DjangoModelPermissions)
    queryset = RadiusBatch.objects.select_related("organization")
    serializer_class = RadiusBatchReadSerializer
    pagination_class = OpenWispPagination
    pagination_page_size = 100

    def retrieve(self, request, *args, **kwargs):
        instance = self.get_object()
        data = self.get_serializer(instance).data
        page = self.paginate_queryset(instance.users.order_by("pk"))
        users = self.get_paginated_response(
            BatchUserSerializer(page, many=True).data
        ).data
        created = data.pop("created")
        modified = data.pop("modified")
        data["users"] = users
        data["created"] = created
        data["modified"] = modified
        return Response(data)

    def perform_destroy(self, instance):
        try:
            instance.delete_if_not_processing()
        except BatchProcessingError:
            raise Conflict(
                _(
                    "The radius batch object is currently being processed"
                    " and cannot be deleted."
                )
            )
        except RadiusBatch.DoesNotExist:
            raise NotFound()


batch_detail = BatchDetailView.as_view()


class UserDetailsUpdaterMixin(object):
    def update_user_details(self, user):
        language = get_language_from_request(self.request)
        update_fields = ["last_login"]
        if user.language != language:
            user.language = language
            update_fields.append("language")
        user.last_login = timezone.now()
        user.save(update_fields=update_fields)


class RadiusTokenMixin(object):
    def _radius_accounting_nas_stop(self, user, organization):
        """
        Flags the last open radius session of the
        specific organization as terminated
        """
        radacct = (
            RadiusAccounting.objects.filter(
                username=user, organization=organization, stop_time=None
            )
            .order_by("start_time")
            .last()
        )
        # nothing to update
        if not radacct:
            return
        # an open session found, flag it as terminated
        radacct.terminate_cause = "NAS_Request"
        time = timezone.now()
        radacct.update_time = time
        radacct.stop_time = time
        radacct.full_clean()
        radacct.save()

    def _delete_used_token(self, user, organization):
        try:
            used_radtoken = RadiusToken.objects.get(user=user)
        except RadiusToken.DoesNotExist:
            pass
        else:
            # If organization is changed, stop accounting for
            # the previously used for organization
            in_use_org = used_radtoken.organization
            if in_use_org != organization:
                self._radius_accounting_nas_stop(user, in_use_org)
            used_radtoken.delete()

    def get_or_create_radius_token(
        self, user, organization, enable_auth=True, renew=True, password_based=None
    ):
        if not organization.is_active:
            raise DjangoPermissionDenied(
                _("The organization {organization} is currently disabled.").format(
                    organization=organization.name
                )
            )
        if renew:
            self._delete_used_token(user, organization)
        try:
            radius_token = RadiusToken.objects.get_or_create(
                user=user, organization=organization
            )[0]
        except IntegrityError:
            radius_token = RadiusToken.objects.get(user=user)
            self._radius_accounting_nas_stop(user, radius_token.organization)
            radius_token.organization = organization
        radius_token.can_auth = enable_auth
        radius_token.password_based = password_based
        radius_token.full_clean()
        radius_token.save()
        # Create a cache for 24 hours so that next
        # user request is responded quickly.
        if enable_auth:
            cache.set(f"rt-{user.username}", str(organization.pk), 86400)
        return radius_token


@method_decorator(
    name="post",
    decorator=swagger_auto_schema(
        operation_description=(
            "Used by users to create new accounts, usually to access the internet."
        ),
        responses={201: RegisterResponse},
    ),
)
class RegisterView(
    ThrottledAPIMixin, RadiusTokenMixin, DispatchOrgMixin, BaseRegisterView
):
    authentication_classes = tuple()
    permission_classes = (IsRegistrationEnabled,)
    queryset = User.objects.none()

    def get_response_data(self, user):
        data = super().get_response_data(user)
        radius_token = self.get_or_create_radius_token(
            user, self.organization, enable_auth=False
        )
        data["radius_user_token"] = radius_token.key
        return data


register = RegisterView.as_view()


class ObtainAuthTokenView(
    DispatchOrgMixin,
    RadiusTokenMixin,
    BaseObtainAuthToken,
    IDVerificationHelper,
    UserDetailsUpdaterMixin,
):
    throttle_scope = "obtain_auth_token"
    serializer_class = rest_auth_settings.api_settings.TOKEN_SERIALIZER
    auth_serializer_class = AuthTokenSerializer
    authentication_classes = [SesameAuthentication]

    @method_decorator(csrf_exempt)
    def dispatch(self, request, *args, **kwargs):
        return super(ObtainAuthTokenView, self).dispatch(request, *args, **kwargs)

    @swagger_auto_schema(
        request_body=ObtainTokenRequest, responses={200: ObtainTokenResponse}
    )
    def post(self, request, *args, **kwargs):
        """
        Obtain the user radius token required for authentication in APIs.
        """
        user = request.user
        if user.is_anonymous:
            serializer = self.auth_serializer_class(
                data=request.data, context={"request": request}
            )
            serializer.is_valid(raise_exception=True)
            user = self.get_user(serializer, *args, **kwargs)
        token = create_auth_token(request, user)
        self.get_or_create_radius_token(
            user,
            self.organization,
            renew=renew_required,
            password_based=is_password_based_user(user),
        )
        self.update_user_details(user)
        context = {"view": self, "request": request}
        serializer = self.serializer_class(instance=token, context=context)
        response = RadiusUserSerializer(user, context=context).data
        response.update(serializer.data)
        status_code = 200 if user.is_active else 401
        # If identity verification is required, check if user is verified
        if self._needs_identity_verification(
            {"slug": kwargs["slug"]}
        ) and not self.is_identity_verified_strong(user, self.organization):
            status_code = 401
        return Response(response, status=status_code)

    def get_user(self, serializer, *args, **kwargs):
        user = serializer.validated_data["user"]
        self.validate_membership(user)
        return user

    def validate_membership(self, user):
        if not (user.is_superuser or user.is_member(self.organization)):
            if get_organization_radius_settings(
                self.organization, "registration_enabled"
            ):
                try:
                    with transaction.atomic():
                        try:
                            OrganizationUser.objects.get(
                                user=user, organization=self.organization
                            )
                        except OrganizationUser.DoesNotExist:
                            try:
                                with transaction.atomic():
                                    org_user = OrganizationUser(
                                        user=user, organization=self.organization
                                    )
                                    try:
                                        org_user.full_clean()
                                    except ValidationError as error:
                                        # Validation can see a concurrent membership
                                        # after the initial lookup.
                                        non_field_errors = error.error_dict.get(
                                            "__all__", []
                                        )
                                        if not any(
                                            validation_error.code == "unique_together"
                                            for validation_error in non_field_errors
                                        ):
                                            raise
                                        try:
                                            OrganizationUser.objects.get(
                                                user=user,
                                                organization=self.organization,
                                            )
                                        except OrganizationUser.DoesNotExist:
                                            raise error
                                    else:
                                        org_user.save()
                            except IntegrityError:
                                OrganizationUser.objects.get(
                                    user=user, organization=self.organization
                                )
                        RegisteredUser.get_or_create_for_user_and_org(
                            user=user,
                            organization=self.organization,
                            defaults={"method": "pending_verification"},
                        )
                except ValidationError as error:
                    validation_errors = error.message_dict
                    non_field_errors = validation_errors.pop("__all__", None)
                    if non_field_errors is not None:
                        validation_errors["non_field_errors"] = non_field_errors
                    raise serializers.ValidationError(validation_errors)
            else:
                message = _(
                    "{organization} does not allow self registration of new accounts."
                ).format(organization=self.organization.name)
                raise PermissionDenied(message)


obtain_auth_token = ObtainAuthTokenView.as_view()


class ValidateTokenSerializer(serializers.Serializer):
    token = serializers.CharField()


class ValidateAuthTokenView(
    DispatchOrgMixin,
    RadiusTokenMixin,
    CreateAPIView,
    IDVerificationHelper,
    UserDetailsUpdaterMixin,
):
    throttle_scope = "validate_auth_token"
    serializer_class = ValidateTokenSerializer

    @swagger_auto_schema(request_body=ValidateTokenSerializer)
    def post(self, request, *args, **kwargs):
        """
        Used to check whether the auth token of a user is valid or not.
        """
        request_token = request.data.get("token")
        response = {"response_code": "BLANK_OR_INVALID_TOKEN"}
        if request_token:
            try:
                token = (
                    UserToken.objects.select_related(
                        "user",
                    )
                    .prefetch_related(
                        "user__registered_users",
                    )
                    .get(key=request_token)
                )
            except UserToken.DoesNotExist:
                pass
            else:
                user = token.user
                self.get_or_create_radius_token(
                    user,
                    self.organization,
                    renew=renew_required,
                    password_based=is_password_based_user(user),
                )
                # user may be in the process of changing the phone number
                # in that case show the new phone number (which is not verified yet)
                if not self.is_identity_verified_strong(user, self.organization):
                    phone_token = (
                        PhoneToken.objects.filter(user=user)
                        .order_by("-created")
                        .first()
                    )
                    user.phone_number = (
                        phone_token.phone_number if phone_token else user.phone_number
                    )
                context = {"view": self, "request": request}
                response = RadiusUserSerializer(user, context=context).data
                token_data = rest_auth_settings.api_settings.TOKEN_SERIALIZER(
                    token, context=context
                ).data
                token_data["auth_token"] = token_data.pop("key")
                token_data["response_code"] = "AUTH_TOKEN_VALIDATION_SUCCESSFUL"
                response.update(token_data)
                self.update_user_details(token.user)
                return Response(response, 200)
        return Response(response, 401)


validate_auth_token = ValidateAuthTokenView.as_view()


class UserAccountingFilter(AccountingFilter):
    class Meta(AccountingFilter.Meta):
        fields = [
            field for field in AccountingFilter.Meta.fields if field != "username"
        ]


@method_decorator(
    name="get",
    decorator=swagger_auto_schema(
        operation_description="""
        **Requires the user auth token (Bearer Token).**
        Returns the radius sessions of the logged-in user and the organization
        specified in the URL.
        """,
    ),
)
class UserAccountingView(ThrottledAPIMixin, DispatchOrgMixin, ListAPIView):
    authentication_classes = (BearerAuthentication, SessionAuthentication)
    permission_classes = (IsAuthenticated,)
    serializer_class = RadiusAccountingSerializer
    pagination_class = AccountingViewPagination
    filter_backends = (DjangoFilterBackend,)
    filterset_class = UserAccountingFilter
    queryset = RadiusAccounting.objects.all().order_by("-start_time")

    def list(self, request, *args, **kwargs):
        self.request = request
        return super().list(request, *args, **kwargs)

    def get_queryset(self):
        if getattr(self, "swagger_fake_view", False):
            return super().get_queryset()  # pragma: no cover
        return (
            super()
            .get_queryset()
            .filter(organization=self.organization, username=self.request.user.username)
        )


user_accounting = UserAccountingView.as_view()


@method_decorator(
    name="get",
    decorator=swagger_auto_schema(
        operation_description="""
        **Requires the user auth token (Bearer Token).**
        Returns the user's RADIUS usage and limit for the organization.
        It executes the relevant counters and returns returns information that
        shows how much time and/or traffic the user has consumed.
        """,
    ),
)
class UserRadiusUsageView(ThrottledAPIMixin, DispatchOrgMixin, RetrieveAPIView):
    authentication_classes = (BearerAuthentication, SessionAuthentication)
    permission_classes = (IsAuthenticated,)
    queryset = User.objects.none()
    serializer_class = UserRadiusUsageSerializer

    def get_object(self):
        return self.request.user


user_radius_usage = UserRadiusUsageView.as_view()


class PasswordChangeView(ThrottledAPIMixin, DispatchOrgMixin, BasePasswordChangeView):
    authentication_classes = (BearerAuthentication,)

    def get_permissions(self):
        return [IsAuthenticated()]

    def get_object(self):
        return self.request.user

    @swagger_auto_schema(responses={200: '`{"detail":"New password has been saved."}`'})
    def post(self, request, *args, **kwargs):
        """
        **Requires the user auth token (Bearer Token).**
        Allows users to change their password after using
        the `Reset password` endpoint.
        """
        self.validate_membership(request.user)
        return super().update(request, *args, **kwargs)


password_change = PasswordChangeView.as_view()


class PasswordResetView(ThrottledAPIMixin, DispatchOrgMixin, BasePasswordResetView):
    authentication_classes = tuple()
    throttle_classes = PASSWORD_RESET_THROTTLE_CLASSES

    @swagger_auto_schema(
        responses={
            200: '`{"detail": "Password reset e-mail has been sent."}`',
            400: '`{"input": ["This field is required."]}`',
            404: '`{"detail": "No Organization matches the given query."}`',
        }
    )
    def post(self, request, *args, **kwargs):
        """
        This is the classic "password forgotten recovery feature" which
        sends a reset password token to the email of the user.
        The input field can be an email, an username or
        a phone number (if mobile phone verification is in use).
        """
        return super().post(request, *args, **kwargs)

    def get_users(self, identifier):
        """
        Return active users matching ``identifier`` who belong to this organization.

        Superusers are always included, regardless of organization membership,
        consistent with ``DispatchOrgMixin.validate_membership()``. Always
        returns a queryset and never reveals whether ``identifier`` exists
        outside this organization. Both an unknown identifier and a user who is
        not a member of this organization (and not a superuser) produce an
        empty queryset, allowing the password reset endpoint to return the same
        success response in all cases and preventing user enumeration.
        """
        app_label = User._meta.app_config.label
        return (
            auth_backend.get_users(identifier)
            .filter(is_active=True)
            .filter(
                Q(is_superuser=True)
                | Q(
                    **{
                        f"{app_label}_organizationuser__organization": (
                            self.organization
                        ),
                        f"{app_label}_organizationuser__organization__is_active": (
                            True
                        ),
                    }
                )
            )
            .distinct()
        )

    def get_password_reset_url(self, user, token):
        uid = user_pk_to_url_str(user)
        password_reset_urls = app_settings.PASSWORD_RESET_URLS
        password_reset_url_template = app_settings.DEFAULT_PASSWORD_RESET_URL
        org_radius_settings = self.organization.radius_settings
        # password_reset_url is a FallbackCharField, so it always resolves to
        # DEFAULT_PASSWORD_RESET_URL. Only a value different from the default
        # indicates an organization-specific override; otherwise fall back to
        # OPENWISP_RADIUS_PASSWORD_RESET_URLS.
        if (
            org_radius_settings.password_reset_url
            and org_radius_settings.password_reset_url
            != app_settings.DEFAULT_PASSWORD_RESET_URL
        ):
            password_reset_url_template = org_radius_settings.password_reset_url
        else:
            password_reset_url_template = password_reset_urls.get(
                str(self.organization.pk), password_reset_url_template
            )
        return password_reset_url_template.format(
            organization=self.organization.slug,
            uid=uid,
            token=token,
            site=get_current_site(self.request).domain,
        )


password_reset = PasswordResetView.as_view()


class PasswordResetConfirmView(
    ThrottledAPIMixin, DispatchOrgMixin, BasePasswordResetConfirmView
):
    authentication_classes = tuple()
    throttle_classes = PASSWORD_RESET_THROTTLE_CLASSES

    @swagger_auto_schema(
        responses={
            200: '`{"detail": "Password has been reset with the new password."}`',
        }
    )
    def post(self, request, *args, **kwargs):
        """
        Allows users to confirm their reset password after having
        it requested via the `Reset password` endpoint.
        """
        return super().post(request, *args, **kwargs)

    def validate_user(self, user):
        self.validate_membership(user)


password_reset_confirm = PasswordResetConfirmView.as_view()


class CreatePhoneTokenView(
    ErrorDictMixin, BaseThrottle, DispatchOrgMixin, CreateAPIView
):
    throttle_scope = "create_phone_token"
    authentication_classes = (BearerAuthentication,)
    permission_classes = (
        IsSmsVerificationEnabled,
        IsAuthenticated,
    )

    def get_ident(self, request):
        """Override DRF's client-ID lookup for the SMS token IP quota.

        X-Forwarded-For is caller-controlled and could bypass the quota.
        Reverse proxies must replace REMOTE_ADDR with the client address.
        """
        return get_client_ip(request)

    @swagger_auto_schema(
        operation_description=("""
            **Requires the user auth token (Bearer Token).**
            Used for SMS verification, sends a code via SMS to the
            phone number of the user.
            """),
        request_body=no_body,
        responses={201: ""},
    )
    def post(self, request, *args, **kwargs):
        # Required for drf-yasg
        return super().post(request, *args, **kwargs)

    def create(self, *args, **kwargs):
        request = self.request
        self.validate_membership(request.user)
        # only the change phone number endpoint can change the phone number
        phone_number = kwargs.pop("phone_number", request.user.phone_number)
        phone_token = PhoneToken(
            user=request.user,
            organization=self.organization,
            ip=self.get_ident(request),
            phone_number=phone_number,
        )
        org_cooldown = self.organization.radius_settings.sms_cooldown
        try:
            with transaction.atomic():
                # acquire lock on the user to prevent bypassing
                # cooldown period with concurrent requests
                phone_token.user = (
                    get_user_model().objects.select_for_update().get(pk=request.user.pk)
                )
                phone_token.full_clean()
                if kwargs.get("enforce_unverified", True):
                    phone_token._validate_already_verified(
                        organization=self.organization
                    )
                self.enforce_sms_request_cooldown(org_cooldown, phone_number)
                phone_token.save()
        except ValidationError as e:
            error_dict = self._get_error_dict(e)
            raise serializers.ValidationError(error_dict)
        except UserAlreadyVerified as e:
            raise serializers.ValidationError({"user": str(e)})
        except SmsAttemptCooldownException as e:
            return Response(
                {"non_field_errors": [str(e)], "cooldown": e.cooldown}, status=400
            )
        return Response(
            {"cooldown": org_cooldown},
            status=201,
        )

    def enforce_sms_request_cooldown(self, cooldown, phone_number):
        # enforce SMS_COOLDOWN
        datetime_now = timezone.now()
        last_phone_token = (
            PhoneToken.objects.filter(
                user=self.request.user,
                organization=self.organization,
                phone_number=phone_number,
                created__gt=datetime_now - timezone.timedelta(seconds=cooldown),
            )
            .only("created")
            .first()
        )
        if last_phone_token:
            remaining_cooldown = cooldown - round(
                (datetime_now - last_phone_token.created).total_seconds()
            )
            raise SmsAttemptCooldownException(
                _("Wait before requesting another SMS token."),
                cooldown=remaining_cooldown,
            )


create_phone_token = CreatePhoneTokenView.as_view()


class GetPhoneTokenStatusView(DispatchOrgMixin, GenericAPIView):
    throttle_scope = "phone_token_status"
    authentication_classes = (BearerAuthentication,)
    permission_classes = (
        IsSmsVerificationEnabled,
        IsAuthenticated,
    )
    serializer_class = serializers.Serializer

    @swagger_auto_schema(
        operation_description=("""
            **Requires the user auth token (Bearer Token).**
            Used for SMS verification, allows checking whether an active
            SMS token was already requested for the mobile phone number
            of the logged in account.
            """),
        responses={200: '`{"active":"true/false"}`'},
    )
    def get(self, request, *args, **kwargs):
        user = request.user
        self.validate_membership(user)
        is_active = PhoneToken.objects.filter(
            user=request.user,
            organization=self.organization,
            phone_number=user.phone_number,
            valid_until__gte=timezone.now(),
            verified=False,
        ).exists()
        return Response(
            data={"active": is_active},
            status=200,
        )


get_phone_token_status = GetPhoneTokenStatusView.as_view()


class ValidatePhoneTokenView(DispatchOrgMixin, GenericAPIView):
    throttle_scope = "validate_phone_token"
    authentication_classes = (BearerAuthentication,)
    permission_classes = (
        IsSmsVerificationEnabled,
        IsAuthenticated,
    )
    serializer_class = ValidatePhoneTokenSerializer

    def _error_response(self, message, key="non_field_errors", status=400):
        return Response({key: [message]}, status=status)

    @swagger_auto_schema(responses={201: ""})
    def post(self, request, *args, **kwargs):
        """
        **Requires the user auth token (Bearer Token).**
        Used for SMS verification, allows users to validate the
        code they receive via SMS.
        """
        user = request.user
        self.validate_membership(user)
        serializer = self.get_serializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        with transaction.atomic():
            phone_token = (
                PhoneToken.objects.select_for_update()
                .filter(user=user, organization=self.organization)
                .order_by("-created")
                .first()
            )
            if not phone_token:
                return self._error_response(
                    _("No verification code found in the system for this user.")
                )
            try:
                is_valid = phone_token.is_valid(
                    serializer.data["code"], organization=self.organization
                )
            except PhoneTokenException as e:
                return self._error_response(str(e))
        if not is_valid:
            return self._error_response(_("Invalid code."))
        else:
            old_phone_number = str(user.phone_number) if user.phone_number else None
            phone_number_changed = old_phone_number and old_phone_number != str(
                phone_token.phone_number
            )
            if phone_number_changed:
                # The shipped registration methods only tie identity verification
                # to the stored phone number for mobile_phone entries.
                RegisteredUser.objects.filter(
                    user=user,
                    method="mobile_phone",
                ).exclude(organization=self.organization,).update(is_verified=False)
            reg_user, __ = RegisteredUser.get_or_create_for_user_and_org(
                user=user,
                organization=self.organization,
                defaults={
                    "is_verified": True,
                    "method": "mobile_phone",
                },
            )
            reg_user.is_verified = True
            reg_user.method = "mobile_phone"
            # Update username if phone_number is used as username
            if user.username == user.phone_number:
                user.username = phone_token.phone_number
            # now that the phone number is verified
            # we can write it to the user field
            user.phone_number = phone_token.phone_number
            user.save()
            reg_user.save()
            # Delete any cached radius token for either the previous or current
            # phone number so callers cannot keep using stale cached entries.
            cache_keys = {f"rt-{phone_token.phone_number}"}
            if old_phone_number:
                cache_keys.add(f"rt-{old_phone_number}")
            for cache_key in cache_keys:
                cache.delete(cache_key)
            return Response(None, status=200)


validate_phone_token = ValidatePhoneTokenView.as_view()


class ChangePhoneNumberView(ThrottledAPIMixin, CreatePhoneTokenView):
    authentication_classes = (BearerAuthentication,)
    permission_classes = (
        IsSmsVerificationEnabled,
        IsAuthenticated,
    )
    serializer_class = ChangePhoneNumberSerializer

    @swagger_auto_schema(
        operation_description=("""
            **Requires the user auth token (Bearer Token).**
            Allows users to change their phone number, will flag the
            user as inactive and send them a verification code via SMS.
            """),
        responses={200: ""},
    )
    def post(self, request, *args, **kwargs):
        # Required for drf-yasg
        return super().post(request, *args, **kwargs)

    def create(self, *args, **kwargs):
        serializer = self.get_serializer(
            data=self.request.data, context=self.get_serializer_context()
        )
        serializer.is_valid(raise_exception=True)
        # attempt to create the phone token before
        # the user is marked unverified, so that if the
        # creation of the phone token fails, the
        # the user's is_verified state remains unchanged
        self.create_phone_token(
            *args, phone_number=serializer.validated_data["phone_number"], **kwargs
        )
        serializer.save()
        return Response(None, status=200)

    def create_phone_token(self, *args, **kwargs):
        kwargs["enforce_unverified"] = False
        return super().create(*args, **kwargs)


change_phone_number = ChangePhoneNumberView.as_view()


class UpdateRegisteredUserMethodView(DispatchOrgMixin, GenericAPIView):
    authentication_classes = (BearerAuthentication, SessionAuthentication)
    permission_classes = (IsAuthenticated,)
    serializer_class = UpdateRegisteredUserMethodSerializer

    @swagger_auto_schema(
        operation_description=("""
            **Requires the user auth token (Bearer Token).**
            Allows users to update their organization-specific registration
            method.
            The method can only be updated when it is currently
            set to 'pending_verification'.
            Once updated, it cannot be changed again via this endpoint.
            """),
        responses={
            200: "Method updated successfully",
            400: (
                "Invalid request (method is not 'pending_verification' "
                "or invalid method value)"
            ),
            401: "Authentication required",
            404: "RegisteredUser not found for this user and organization",
        },
    )
    def post(self, request, slug):
        user = request.user
        self.validate_membership(user)
        reg_user = get_object_or_404(
            RegisteredUser,
            user_id=user.pk,
            organization=self.organization,
        )
        serializer = self.get_serializer(
            instance=reg_user, data=request.data, partial=True
        )
        serializer.is_valid(raise_exception=True)
        serializer.save()
        return Response(
            {"method": serializer.instance.method}, status=status.HTTP_200_OK
        )


update_registered_user_registration_method = UpdateRegisteredUserMethodView.as_view()


class RadiusAccountingFilter(AccountingFilter):
    called_station_id = CharFilter(
        field_name="called_station_id", method="filter_mac_address"
    )
    calling_station_id = CharFilter(
        field_name="calling_station_id", method="filter_mac_address"
    )

    def filter_mac_address(self, queryset, name, value):
        """
        The input MAC address in any of these two formats:
            - AA-BB-CC-DD-EE-FF (quadrants separated by hyphen)
            - AA:BB:CC:DD:EE:FF (quadrants separated by colon)
        The below lookup ensures that the filtering is
        case-insensitive and works across different formats.
        """
        lookup = f"{name}__iexact"
        return queryset.filter(
            Q(**{lookup: value.replace(":", "-")})
            | Q(**{lookup: value.replace("-", ":")})
        )


@method_decorator(
    name="get",
    decorator=swagger_auto_schema(
        operation_description="""
        Returns all RADIUS sessions of user managed organizations.
        """,
    ),
)
class RadiusAccountingView(ProtectedAPIMixin, FilterByOrganizationManaged, ListAPIView):
    throttle_scrope = "radius_accounting_list"
    serializer_class = RadiusAccountingSerializer
    pagination_class = AccountingViewPagination
    filter_backends = (DjangoFilterBackend,)
    filterset_class = RadiusAccountingFilter
    queryset = RadiusAccounting.objects.all().order_by("-start_time")


radius_accounting = RadiusAccountingView.as_view()


class RadiusGroupFilter(OrganizationManagedFilter, filters.FilterSet):
    """
    Filter RADIUS groups by organizations managed by the user.
    """

    class Meta(OrganizationManagedFilter.Meta):
        model = RadiusGroup


@method_decorator(
    name="get",
    decorator=swagger_auto_schema(
        operation_description="""
        Returns a list of RADIUS groups for the organizations managed by the user.
        """,
    ),
)
@method_decorator(
    name="post",
    decorator=swagger_auto_schema(
        operation_description="""
        Creates a new RADIUS group for an organization managed by the user.
        """,
    ),
)
class RadiusGroupListView(
    ProtectedAPIMixin, FilterByOrganizationManaged, ListCreateAPIView
):
    serializer_class = RadiusGroupSerializer
    queryset = RadiusGroup.objects.order_by("name")
    filterset_class = RadiusGroupFilter
    filter_backends = [DjangoFilterBackend, SearchFilter]
    search_fields = ["name"]
    pagination_class = OpenWispPagination
    pagination_page_size = 20


radius_group_list = RadiusGroupListView.as_view()


@method_decorator(
    name="get",
    decorator=swagger_auto_schema(
        operation_description="""
        Returns a single RADIUS group by its UUID.
        """,
    ),
)
@method_decorator(
    name="put",
    decorator=swagger_auto_schema(
        operation_description="""
        Updates a RADIUS group identified by its UUID.
        """,
    ),
)
@method_decorator(
    name="patch",
    decorator=swagger_auto_schema(
        operation_description="""
        Partially updates a RADIUS group identified by its UUID.
        """,
    ),
)
@method_decorator(
    name="delete",
    decorator=swagger_auto_schema(
        operation_description="""
        Deletes a RADIUS group identified by its UUID.
        """,
    ),
)
class RadiusGroupDetailView(
    ProtectedAPIMixin, FilterByOrganizationManaged, RetrieveUpdateDestroyAPIView
):
    serializer_class = RadiusGroupSerializer
    queryset = RadiusGroup.objects.order_by("name")


radius_group_detail = RadiusGroupDetailView.as_view()


class BaseRadiusUserGroupView(ProtectedAPIMixin, FilterByParentManaged):
    """
    Base view for RadiusUserGroup management.
    Provides user parent filtering and queryset logic.
    """

    serializer_class = RadiusUserGroupSerializer
    queryset = RadiusUserGroup.objects.select_related("group", "user").order_by(
        "-created"
    )

    def get_queryset(self):
        if getattr(self, "swagger_fake_view", False):
            return self.queryset.none()
        qs = (
            super()
            .get_queryset()
            .filter(
                user_id=self.kwargs["user_pk"],
            )
        )
        if self.request.user.is_superuser:
            return qs
        return qs.filter(
            group__organization__in=self.request.user.organizations_managed
        )

    def get_parent_queryset(self):
        return User.objects.filter(pk=self.kwargs["user_pk"])

    def get_organization_queryset(self, qs):
        """Filter users by organizations the request user manages."""
        orgs = self.request.user.organizations_managed
        app_label = User._meta.app_config.label
        filter_kwargs = {
            # exclude superusers
            "is_superuser": False,
            # ensure user is member of the org
            f"{app_label}_organizationuser__organization_id__in": orgs,
        }
        return qs.filter(**filter_kwargs).distinct()


class RadiusUserGroupFilter(OrganizationManagedFilter, filters.FilterSet):
    """
    Filter RADIUS groups by organizations managed by the user.
    """

    # Disable parent's organization_slug; use group__organization__slug instead
    organization_slug = None

    class Meta(OrganizationManagedFilter.Meta):
        model = RadiusUserGroup
        fields = ["group__organization", "group__organization__slug"]


@method_decorator(
    name="get",
    decorator=swagger_auto_schema(
        operation_description="""
        Returns the list of RADIUS user groups for a specific user.
        """,
    ),
)
@method_decorator(
    name="post",
    decorator=swagger_auto_schema(
        operation_description="""
        Creates a new RADIUS user group assignment for the user.
        """,
    ),
)
class RadiusUserGroupListCreateView(BaseRadiusUserGroupView, ListCreateAPIView):
    pagination_class = OpenWispPagination
    pagination_page_size = 20
    filter_backends = [DjangoFilterBackend]
    filterset_class = RadiusUserGroupFilter


radius_user_group_list = RadiusUserGroupListCreateView.as_view()


@method_decorator(
    name="get",
    decorator=swagger_auto_schema(
        operation_description="""
        Returns a single RADIUS user group by its UUID.
        """,
    ),
)
@method_decorator(
    name="put",
    decorator=swagger_auto_schema(
        operation_description="""
        Updates a RADIUS user group identified by its UUID.
        """,
    ),
)
@method_decorator(
    name="patch",
    decorator=swagger_auto_schema(
        operation_description="""
        Partially updates a RADIUS user group identified by its UUID.
        """,
    ),
)
@method_decorator(
    name="delete",
    decorator=swagger_auto_schema(
        operation_description="""
        Deletes a RADIUS user group identified by its UUID.
        """,
    ),
)
class RadiusUserGroupDetailView(BaseRadiusUserGroupView, RetrieveUpdateDestroyAPIView):
    organization_field = "group__organization"


radius_user_group_detail = RadiusUserGroupDetailView.as_view()
