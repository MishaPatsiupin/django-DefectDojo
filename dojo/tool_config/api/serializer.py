from rest_framework import serializers

from dojo.tool_config.models import Tool_Configuration
from dojo.utils import dojo_crypto_encrypt


class ToolConfigurationSerializer(serializers.ModelSerializer):
    class Meta:
        model = Tool_Configuration
        fields = "__all__"
        extra_kwargs = {
            "password": {"write_only": True},
            "ssh": {"write_only": True},
            "api_key": {"write_only": True},
        }

    def validate(self, data):
        url_changed = self.instance is not None and "url" in data and (data["url"] or "") != (self.instance.url or "")
        for field in ("password", "ssh", "api_key"):
            if field not in data:
                continue
            if data[field]:
                data[field] = dojo_crypto_encrypt(data[field])
            elif self.instance is not None:
                data[field] = None if url_changed else getattr(self.instance, field)
            else:
                data.pop(field)
        return super().validate(data)
