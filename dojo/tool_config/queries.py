from crum import get_current_user

from dojo.request_cache import cache_for_request_or_task
from dojo.tool_config.models import Tool_Configuration


@cache_for_request_or_task
def get_authorized_tool_configurations(user=None):
    user = user if user is not None else get_current_user()
    if user is None or getattr(user, "is_anonymous", False):
        return Tool_Configuration.objects.none()

    from dojo.authorization.authorization import user_has_configuration_permission  # noqa: PLC0415

    if user_has_configuration_permission(user, "dojo.view_tool_configuration"):
        return Tool_Configuration.objects.all().order_by("id")
    return Tool_Configuration.objects.none()
