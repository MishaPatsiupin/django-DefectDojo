"""The configuration API is restored without restoring the removed pull parsers."""

from pathlib import Path

from django.apps import apps
from django.urls import reverse

import dojo.models
from dojo.api_v2.serializers import ImportScanSerializer, ReImportScanSerializer
from dojo.models import Test, Tool_Configuration, User
from dojo.tools.factory import PARSERS
from dojo.utils import prepare_for_view
from unittests.dojo_test_case import DojoAPITestCase, get_unit_tests_scans_path, versioned_fixtures

REMOVED_SCAN_TYPES = (
    "BlackDuck API",
    "Bugcrowd API Import",
    "Cobalt.io API Import",
    "Edgescan Scan",
    "SonarQube API Import",
    "Vulners",
)


@versioned_fixtures
class TestApiScanConfigurationAPI(DojoAPITestCase):
    fixtures = ["dojo_testdata.json"]

    def setUp(self):
        super().setUp()
        self.login_as_admin()

    def test_the_pull_parsers_are_not_registered(self):
        for scan_type in REMOVED_SCAN_TYPES:
            with self.subTest(scan_type=scan_type):
                self.assertNotIn(scan_type, PARSERS)

    def test_the_file_parsers_of_the_same_tools_stay(self):
        for scan_type in ("BugCrowd Scan", "Cobalt.io Scan", "SonarQube Scan", "Coverity API"):
            with self.subTest(scan_type=scan_type):
                self.assertIn(scan_type, PARSERS)

    def test_the_parser_packages_are_gone(self):
        tools = Path(dojo.models.__file__).parent / "tools"
        for name in ("api_blackduck", "api_bugcrowd", "api_cobalt", "api_edgescan", "api_sonarqube", "api_vulners"):
            with self.subTest(package=name):
                self.assertFalse((tools / name / "parser.py").exists())

    def test_the_model_is_restored_but_the_test_field_and_pull_parsers_stay_removed(self):
        self.assertTrue(hasattr(dojo.models, "Product_API_Scan_Configuration"))
        self.assertIsNotNone(apps.get_model("dojo", "Product_API_Scan_Configuration"))
        self.assertNotIn("api_scan_configuration", {field.name for field in Test._meta.get_fields()})

    def test_the_configuration_endpoints_are_restored(self):
        for basename in ("product_api_scan_configuration", "asset_api_scan_configuration"):
            with self.subTest(basename=basename):
                self.assertEqual(f"/api/v2/{basename}s/", reverse(f"{basename}-list"))
        for path in ("/api/v2/product_api_scan_configurations/", "/api/v2/asset_api_scan_configurations/"):
            with self.subTest(path=path):
                self.assertEqual(200, self.client.get(path).status_code)

    def test_the_classic_product_configuration_pages_are_restored(self):
        for name in (
            "add_api_scan_configuration",
            "view_api_scan_configurations",
            "edit_api_scan_configuration",
            "delete_api_scan_configuration",
        ):
            with self.subTest(name=name):
                args = (1, 1) if name.startswith(("edit_", "delete_")) else (1,)
                self.assertIn("api_scan_configuration", reverse(name, args=args))

    def test_the_product_configuration_page_renders_for_an_authorized_user(self):
        self.client.force_login(User.objects.get(username="admin"))
        response = self.client.get(reverse("view_api_scan_configurations", args=(1,)))

        self.assertEqual(200, response.status_code)
        self.assertContains(response, "API Scan Configurations")

    def test_the_pull_import_serializers_stay_removed(self):
        for serializer in (ImportScanSerializer, ReImportScanSerializer):
            with self.subTest(serializer=serializer.__name__):
                self.assertNotIn("api_scan_configuration", serializer().fields)

    def test_an_import_that_still_sends_the_parameter_succeeds(self):
        with (get_unit_tests_scans_path("zap") / "0_zap_sample.xml").open(encoding="utf-8") as scan:
            response = self.import_scan(
                {
                    "scan_type": "ZAP Scan",
                    "engagement": 1,
                    "file": scan,
                    "api_scan_configuration": 1,
                },
                201,
            )
        test = Test.objects.get(id=response["test"])
        self.assertEqual("ZAP Scan", test.test_type.name)
        self.assertNotIn("api_scan_configuration", self.get_test_api(test.id))

    def test_restored_api_can_create_configurations_without_returning_credentials(self):
        type_response = self.client.post(
            "/api/v2/tool_types/",
            {"name": "Regression API scanner"},
            format="json",
        )
        self.assertEqual(201, type_response.status_code, type_response.content)

        config_response = self.client.post(
            "/api/v2/tool_configurations/",
            {
                "name": "Regression credentials",
                "tool_type": type_response.data["id"],
                "password": "do-not-return-password",
                "ssh": "do-not-return-ssh-key",
                "api_key": "do-not-return-this",
            },
            format="json",
        )
        self.assertEqual(201, config_response.status_code, config_response.content)
        for field in ("password", "ssh", "api_key"):
            self.assertNotIn(field, config_response.data)
        self.assertNotIn("api_key", config_response.data)
        tool_configuration = Tool_Configuration.objects.get(pk=config_response.data["id"])
        self.assertNotEqual("do-not-return-password", tool_configuration.password)
        self.assertNotEqual("do-not-return-ssh-key", tool_configuration.ssh)
        self.assertNotEqual("do-not-return-this", tool_configuration.api_key)
        self.assertEqual("do-not-return-password", prepare_for_view(tool_configuration.password))
        self.assertEqual("do-not-return-ssh-key", prepare_for_view(tool_configuration.ssh))
        self.assertEqual("do-not-return-this", prepare_for_view(tool_configuration.api_key))
        detail_response = self.client.get(f"/api/v2/tool_configurations/{tool_configuration.id}/")
        self.assertEqual(200, detail_response.status_code)
        self.assertNotIn("api_key", detail_response.data)

        unchanged_response = self.client.patch(
            f"/api/v2/tool_configurations/{tool_configuration.id}/",
            {"password": "", "ssh": "", "api_key": ""},
            format="json",
        )
        self.assertEqual(200, unchanged_response.status_code, unchanged_response.content)
        tool_configuration.refresh_from_db()
        self.assertEqual("do-not-return-password", prepare_for_view(tool_configuration.password))
        self.assertEqual("do-not-return-ssh-key", prepare_for_view(tool_configuration.ssh))
        self.assertEqual("do-not-return-this", prepare_for_view(tool_configuration.api_key))

        changed_url_response = self.client.patch(
            f"/api/v2/tool_configurations/{tool_configuration.id}/",
            {"url": "https://new.example.test", "password": "", "ssh": "", "api_key": ""},
            format="json",
        )
        self.assertEqual(200, changed_url_response.status_code, changed_url_response.content)
        tool_configuration.refresh_from_db()
        self.assertIsNone(tool_configuration.password)
        self.assertIsNone(tool_configuration.ssh)
        self.assertIsNone(tool_configuration.api_key)

        scan_config_response = self.client.post(
            "/api/v2/product_api_scan_configurations/",
            {
                "product": 1,
                "tool_configuration": config_response.data["id"],
                "service_key_1": "project-key",
            },
            format="json",
        )
        self.assertEqual(201, scan_config_response.status_code, scan_config_response.content)
        self.assertEqual("project-key", scan_config_response.data["service_key_1"])

        asset_response = self.client.post(
            "/api/v2/asset_api_scan_configurations/",
            {
                "asset": 1,
                "tool_configuration": config_response.data["id"],
                "service_key_1": "asset-project",
            },
            format="json",
        )
        self.assertEqual(201, asset_response.status_code, asset_response.content)
        self.assertEqual(1, asset_response.data["asset"])
