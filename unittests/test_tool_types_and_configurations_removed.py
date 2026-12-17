import importlib

from django.apps import apps
from django.contrib.auth.models import Permission
from django.test import override_settings
from django.urls import NoReverseMatch, reverse
from rest_framework.test import APIClient

import dojo.models
from dojo.deprecations import get_deprecation
from dojo.models import User
from dojo.urls import v2_api
from dojo.user.utils import get_configuration_permissions_fields
from unittests.dojo_test_case import DojoTestCase, versioned_fixtures

REMOVED_MODELS = ("Tool_Product_Settings", "Tool_Product_History")
RESTORED_API_PATHS = ("tool_types", "tool_configurations")
RESTORED_API_BASENAMES = ("tool_type", "tool_configuration")
REMOVED_API_PATHS = ("tool_product_settings",)
REMOVED_API_BASENAMES = ("tool_product_settings",)
CLASSIC_URL_NAMES = (
    "tool_type",
    "add_tool_type",
    "edit_tool_type",
    "tool_config",
    "add_tool_config",
    "edit_tool_config",
    "new_tool_product",
    "all_tool_product",
    "edit_tool_product",
    "delete_tool_product",
)


@versioned_fixtures
@override_settings(SECURE_SSL_REDIRECT=False)
class TestToolTypesAndConfigurationsRestored(DojoTestCase):
    fixtures = ["dojo_testdata.json"]

    def test_the_types_and_configurations_are_restored(self):
        self.assertTrue(hasattr(dojo.models, "Tool_Type"))
        self.assertTrue(hasattr(dojo.models, "Tool_Configuration"))
        self.assertIsNotNone(apps.get_model("dojo", "Tool_Type"))
        self.assertIsNotNone(apps.get_model("dojo", "Tool_Configuration"))

    def test_the_tool_product_settings_models_stay_removed(self):
        for name in REMOVED_MODELS:
            with self.subTest(model=name):
                self.assertFalse(hasattr(dojo.models, name))
                with self.assertRaises(LookupError):
                    apps.get_model("dojo", name)

    def test_the_models_modules_are_available(self):
        for module in ("dojo.tool_type", "dojo.tool_config"):
            with self.subTest(module=module):
                self.assertIsNotNone(importlib.import_module(module))

    def test_the_type_and_configuration_api_routes_are_registered(self):
        prefixes = {prefix for prefix, _viewset, _basename in v2_api.registry}
        basenames = {basename for _prefix, _viewset, basename in v2_api.registry}
        for path, basename in zip(RESTORED_API_PATHS, RESTORED_API_BASENAMES, strict=True):
            with self.subTest(path=path):
                self.assertIn(path, prefixes)
                self.assertIn(basename, basenames)
                self.assertTrue(reverse(f"{basename}-list").startswith("/api/v2/"))
        for path, basename in zip(REMOVED_API_PATHS, REMOVED_API_BASENAMES, strict=True):
            with self.subTest(path=path):
                self.assertNotIn(path, prefixes)
                self.assertNotIn(basename, basenames)
                with self.assertRaises(NoReverseMatch):
                    reverse(f"{basename}-list")

    def test_the_restored_api_routes_answer_success(self):
        client = APIClient()
        client.force_authenticate(User.objects.get(username="admin"))
        for path in RESTORED_API_PATHS:
            with self.subTest(path=path):
                self.assertEqual(200, client.get(f"/api/v2/{path}/").status_code)

    def test_the_classic_pages_are_gone(self):
        for name in CLASSIC_URL_NAMES:
            with self.subTest(name=name), self.assertRaises(NoReverseMatch):
                reverse(name, args=(1,)) if "tool_product" in name else reverse(name)

    def test_the_declarations_are_gone(self):
        for key in ("tool_type", "tool_configuration"):
            with self.subTest(key=key):
                self.assertIsNone(get_deprecation(key))

    def test_the_configuration_permissions_are_restored(self):
        codenames = {
            f"{action}_{model}"
            for action in ("view", "add", "change", "delete")
            for model in ("tool_type", "tool_configuration")
        }
        granted_codenames = set(
            Permission.objects.filter(
                content_type__app_label="dojo",
                codename__in=codenames,
            ).values_list("codename", flat=True),
        )
        self.assertTrue(codenames <= granted_codenames)
        offered = {
            codename
            for field in get_configuration_permissions_fields(include_disabled=True)
            for codename in field.codenames()
        }
        self.assertTrue(codenames <= offered)
