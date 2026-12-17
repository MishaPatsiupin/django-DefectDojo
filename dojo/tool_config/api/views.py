from django_filters.rest_framework import DjangoFilterBackend

from dojo.api_v2.views import PrefetchDojoModelViewSet
from dojo.authorization import api_permissions as permissions
from dojo.tool_config.api.serializer import ToolConfigurationSerializer
from dojo.tool_config.models import Tool_Configuration


class ToolConfigurationsViewSet(PrefetchDojoModelViewSet):
    serializer_class = ToolConfigurationSerializer
    queryset = Tool_Configuration.objects.none()
    filter_backends = (DjangoFilterBackend,)
    filterset_fields = ["id", "name", "tool_type", "url", "authentication_type"]
    permission_classes = (permissions.UserHasConfigurationPermissionSuperuser,)

    def get_queryset(self):
        return Tool_Configuration.objects.all().order_by("id")
