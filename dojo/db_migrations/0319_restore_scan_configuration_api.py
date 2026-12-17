import django.db.models.deletion
from django.db import migrations, models
from django.utils.translation import gettext_lazy as _


class Migration(migrations.Migration):
    dependencies = [
        ("dojo", "0318_remove_tool_types_and_configurations"),
    ]

    operations = [
        migrations.CreateModel(
            name="Tool_Type",
            fields=[
                ("id", models.AutoField(auto_created=True, primary_key=True, serialize=False, verbose_name="ID")),
                ("name", models.CharField(max_length=200)),
                ("description", models.CharField(blank=True, max_length=2000, null=True)),
            ],
            options={"ordering": ["name"]},
        ),
        migrations.CreateModel(
            name="Tool_Configuration",
            fields=[
                ("id", models.AutoField(auto_created=True, primary_key=True, serialize=False, verbose_name="ID")),
                ("name", models.CharField(max_length=200)),
                ("description", models.CharField(blank=True, max_length=2000, null=True)),
                ("url", models.CharField(blank=True, max_length=2000, null=True)),
                (
                    "authentication_type",
                    models.CharField(
                        blank=True,
                        choices=[("API", "API Key"), ("Password", "Username/Password"), ("SSH", "SSH")],
                        max_length=15,
                        null=True,
                    ),
                ),
                (
                    "extras",
                    models.CharField(
                        blank=True,
                        help_text=_("Additional definitions that will be consumed by scanner"),
                        max_length=255,
                        null=True,
                    ),
                ),
                ("username", models.CharField(blank=True, max_length=200, null=True)),
                ("password", models.CharField(blank=True, max_length=900, null=True)),
                (
                    "auth_title",
                    models.CharField(blank=True, max_length=200, null=True, verbose_name="Title for SSH/API Key"),
                ),
                ("ssh", models.CharField(blank=True, max_length=9000, null=True)),
                ("api_key", models.CharField(blank=True, max_length=900, null=True, verbose_name="API Key")),
                (
                    "tool_type",
                    models.ForeignKey(
                        on_delete=django.db.models.deletion.CASCADE,
                        related_name="tool_type",
                        to="dojo.tool_type",
                    ),
                ),
            ],
            options={"ordering": ["name"]},
        ),
        migrations.CreateModel(
            name="Product_API_Scan_Configuration",
            fields=[
                ("id", models.AutoField(auto_created=True, primary_key=True, serialize=False, verbose_name="ID")),
                ("service_key_1", models.CharField(blank=True, max_length=200, null=True)),
                ("service_key_2", models.CharField(blank=True, max_length=200, null=True)),
                ("service_key_3", models.CharField(blank=True, max_length=200, null=True)),
                ("product", models.ForeignKey(on_delete=django.db.models.deletion.CASCADE, to="dojo.product")),
                (
                    "tool_configuration",
                    models.ForeignKey(on_delete=django.db.models.deletion.CASCADE, to="dojo.tool_configuration"),
                ),
            ],
        ),
    ]
