from django.contrib import messages
from django.contrib.auth.decorators import login_required
from django.http import HttpResponseRedirect
from django.shortcuts import get_object_or_404, render
from django.urls import reverse
from django.utils.translation import gettext as _

from dojo.authorization.authorization import user_has_configuration_permission_or_403
from dojo.tool_type.models import Tool_Type
from dojo.tool_type.ui.forms import ToolTypeForm


@login_required
def tool_type(request):
    user_has_configuration_permission_or_403(request.user, "dojo.view_tool_type")
    types = Tool_Type.objects.order_by("name")
    return render(request, "dojo/tool_type.html", {"confs": types})


@login_required
def new_tool_type(request):
    user_has_configuration_permission_or_403(request.user, "dojo.add_tool_type")
    form = ToolTypeForm(request.POST or None)
    if request.method == "POST" and form.is_valid():
        form.save()
        messages.success(request, _("Tool Type successfully created."))
        return HttpResponseRedirect(reverse("tool_type"))
    return render(request, "dojo/new_tool_type.html", {"tform": form})


@login_required
def edit_tool_type(request, ttid):
    user_has_configuration_permission_or_403(request.user, "dojo.change_tool_type")
    tool_type = get_object_or_404(Tool_Type, pk=ttid)
    form = ToolTypeForm(request.POST or None, instance=tool_type)
    if request.method == "POST" and form.is_valid():
        form.save()
        messages.success(request, _("Tool Type successfully updated."))
        return HttpResponseRedirect(reverse("tool_type"))
    return render(request, "dojo/edit_tool_type.html", {"tform": form})
