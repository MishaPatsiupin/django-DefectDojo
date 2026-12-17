from django.contrib import messages
from django.contrib.auth.decorators import login_required
from django.http import HttpResponseRedirect
from django.shortcuts import get_object_or_404, render
from django.urls import reverse
from django.utils.translation import gettext as _

from dojo.authorization.authorization import user_has_permission_or_403
from dojo.authorization.roles_permissions import Permissions
from dojo.models import Product
from dojo.product.models import Product_API_Scan_Configuration
from dojo.product.ui.forms import ProductAPIScanConfigurationForm
from dojo.utils import Product_Tab


def _product_for_user(request, pid, permission):
    product = get_object_or_404(Product, pk=pid)
    user_has_permission_or_403(request.user, product, permission)
    return product


@login_required
def view_api_scan_configurations(request, pid):
    product = _product_for_user(request, pid, Permissions.Product_View)
    configurations = Product_API_Scan_Configuration.objects.filter(product=product).select_related(
        "tool_configuration",
    )
    product_tab = Product_Tab(product, title=_("API Scan Configurations"), tab="settings")
    return render(
        request,
        "dojo/view_product_api_scan_configurations.html",
        {
            "product": product,
            "product_api_scan_configurations": configurations,
            "product_tab": product_tab,
            "pid": pid,
        },
    )


@login_required
def add_api_scan_configuration(request, pid):
    product = _product_for_user(request, pid, Permissions.Product_Edit)
    form = ProductAPIScanConfigurationForm(
        request.POST or None,
        user=request.user,
    )
    if request.method == "POST" and form.is_valid():
        configuration = form.save(commit=False)
        configuration.product = product
        configuration.save()
        messages.success(request, _("API Scan Configuration added successfully."))
        return HttpResponseRedirect(reverse("view_api_scan_configurations", args=(pid,)))
    product_tab = Product_Tab(product, title=_("Add API Scan Configuration"), tab="settings")
    return render(
        request,
        "dojo/add_product_api_scan_configuration.html",
        {"form": form, "product": product, "product_tab": product_tab},
    )


@login_required
def edit_api_scan_configuration(request, pid, pascid):
    product = _product_for_user(request, pid, Permissions.Product_Edit)
    configuration = get_object_or_404(Product_API_Scan_Configuration, pk=pascid, product=product)
    form = ProductAPIScanConfigurationForm(
        request.POST or None,
        instance=configuration,
        user=request.user,
    )
    if request.method == "POST" and form.is_valid():
        form.save()
        messages.success(request, _("API Scan Configuration successfully updated."))
        return HttpResponseRedirect(reverse("view_api_scan_configurations", args=(pid,)))
    product_tab = Product_Tab(product, title=_("Edit API Scan Configuration"), tab="settings")
    return render(
        request,
        "dojo/edit_product_api_scan_configuration.html",
        {"form": form, "product": product, "product_tab": product_tab},
    )


@login_required
def delete_api_scan_configuration(request, pid, pascid):
    product = _product_for_user(request, pid, Permissions.Product_Edit)
    configuration = get_object_or_404(Product_API_Scan_Configuration, pk=pascid, product=product)
    if request.method == "POST":
        configuration.delete()
        messages.success(request, _("API Scan Configuration deleted."))
        return HttpResponseRedirect(reverse("view_api_scan_configurations", args=(pid,)))
    product_tab = Product_Tab(product, title=_("Delete API Scan Configuration"), tab="settings")
    return render(
        request,
        "dojo/delete_product_api_scan_configuration.html",
        {"product": product, "configuration": configuration, "product_tab": product_tab},
    )
