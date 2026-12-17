from rest_framework import serializers

from dojo.tool_type.models import Tool_Type


class ToolTypeSerializer(serializers.ModelSerializer):
    class Meta:
        model = Tool_Type
        fields = "__all__"

    def validate(self, data):
        if self.instance is None and Tool_Type.objects.filter(name=data.get("name")).exists():
            msg = "A Tool Type with the name already exists"
            raise serializers.ValidationError(msg)
        return data
