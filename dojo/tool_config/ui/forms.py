from django import forms
from django.core.validators import URLValidator
from django.utils.translation import gettext_lazy as _

from dojo.tool_config.models import Tool_Configuration
from dojo.tool_type.models import Tool_Type


class ToolConfigurationForm(forms.ModelForm):
    CREDENTIAL_FIELDS = ("password", "ssh", "api_key")

    tool_type = forms.ModelChoiceField(queryset=Tool_Type.objects.all(), label=_("Tool Type"))
    password = forms.CharField(widget=forms.PasswordInput, required=False, max_length=900)
    ssh = forms.CharField(widget=forms.Textarea, required=False, label=_("SSH Key"))
    api_key = forms.CharField(widget=forms.PasswordInput, required=False, max_length=900, label=_("API Key"))

    class Meta:
        model = Tool_Configuration
        fields = "__all__"

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        for field in self.CREDENTIAL_FIELDS:
            self.initial[field] = ""

    def clean_url(self):
        url = self.cleaned_data.get("url")
        if url:
            URLValidator(schemes=["ssh", "http", "https"])(url)
        return url
