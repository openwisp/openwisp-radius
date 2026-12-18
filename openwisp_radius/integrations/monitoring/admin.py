from django.contrib import admin
from django.urls import reverse
from swapper import load_model

Device = load_model("config", "Device")
RadiusAccounting = load_model("openwisp_radius", "RadiusAccounting")

BaseDeviceAdmin = admin.site._registry[Device].__class__


class DeviceAdmin(BaseDeviceAdmin):
    change_form_template = "admin/config/radius-monitoring/device/change_form.html"

    class Media:
        js = tuple(BaseDeviceAdmin.Media.js) + (
            "radius-monitoring/js/device-change.js",
        )
        css = {
            "all": ("radius-monitoring/css/device-change.css",)
            + BaseDeviceAdmin.Media.css["all"]
        }

    def get_extra_context(self, pk=None):
        ctx = super().get_extra_context(pk)
        ctx.update(
            {
                "radius_accounting_api_endpoint": reverse(
                    "radius:radius_accounting_list"
                ),
                "radius_accounting": reverse(
                    f"admin:{RadiusAccounting._meta.app_label}"
                    f"_{RadiusAccounting._meta.model_name}_changelist"
                ),
            }
        )
        return ctx

    def render_change_form(self, request, context, *args, **kwargs):
        """Check the active model's permissions because RadiusAccounting is swappable.

        A template check using the standard app label and model name may not
        match the permissions of an extended app's accounting model.
        """
        opts = RadiusAccounting._meta
        context["can_view_radius_accounting"] = request.user.has_perm(
            f"{opts.app_label}.view_{opts.model_name}"
        ) or request.user.has_perm(f"{opts.app_label}.change_{opts.model_name}")
        return super().render_change_form(request, context, *args, **kwargs)


admin.site.unregister(Device)
admin.site.register(Device, DeviceAdmin)
