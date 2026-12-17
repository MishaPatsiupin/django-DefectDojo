from django.contrib import messages
from django.contrib.auth.decorators import login_required
from django.http import HttpResponseRedirect
from django.shortcuts import get_object_or_404, render
from django.urls import reverse
from django.utils.translation import gettext as _

from dojo.authorization.authorization import user_has_configuration_permission_or_403
from dojo.tool_config.models import Tool_Configuration
from dojo.tool_config.ui.forms import ToolConfigurationForm
from dojo.utils import dojo_crypto_encrypt


def _save_credentials(form, instance, original_url=None, stored_credentials=None):
    updated = form.save(commit=False)
    same_url = original_url is None or updated.url == original_url
    stored_credentials = stored_credentials or {}
    for field in ("password", "ssh"):
        submitted = form.cleaned_data.get(field)
        if submitted:
            setattr(updated, field, dojo_crypto_encrypt(submitted))
        elif not same_url:
            setattr(updated, field, None)
        elif original_url is not None:
            setattr(updated, field, stored_credentials[field])
    submitted_api_key = form.cleaned_data.get("api_key")
    if submitted_api_key:
        updated.api_key = dojo_crypto_encrypt(submitted_api_key)
    elif not same_url:
        updated.api_key = None
    elif original_url is not None:
        updated.api_key = stored_credentials["api_key"]
    return updated


@login_required
def tool_config(request):
    user_has_configuration_permission_or_403(request.user, "dojo.view_tool_configuration")
    configurations = Tool_Configuration.objects.select_related("tool_type").order_by("name")
    return render(request, "dojo/tool_config.html", {"confs": configurations})


@login_required
def new_tool_config(request):
    user_has_configuration_permission_or_403(request.user, "dojo.add_tool_configuration")
    form = ToolConfigurationForm(request.POST or None)
    if request.method == "POST" and form.is_valid():
        configuration = _save_credentials(form, None)
        configuration.save()
        messages.success(request, _("Tool Configuration successfully created."))
        return HttpResponseRedirect(reverse("tool_config"))
    return render(request, "dojo/new_tool_config.html", {"tform": form})


@login_required
def edit_tool_config(request, ttid):
    user_has_configuration_permission_or_403(request.user, "dojo.change_tool_configuration")
    configuration = get_object_or_404(Tool_Configuration, pk=ttid)
    original_url = configuration.url
    stored_credentials = {field: getattr(configuration, field) for field in ToolConfigurationForm.CREDENTIAL_FIELDS}
    form = ToolConfigurationForm(request.POST or None, instance=configuration)
    if request.method == "POST" and form.is_valid():
        updated = _save_credentials(form, configuration, original_url, stored_credentials)
        updated.save()
        messages.success(request, _("Tool Configuration successfully updated."))
        return HttpResponseRedirect(reverse("tool_config"))
    return render(request, "dojo/edit_tool_config.html", {"tform": form})
