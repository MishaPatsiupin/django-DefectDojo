from django import forms

from dojo.tool_type.models import Tool_Type


class ToolTypeForm(forms.ModelForm):
    class Meta:
        model = Tool_Type
        fields = ("name", "description")

    def clean_name(self):
        name = self.cleaned_data["name"]
        duplicate = Tool_Type.objects.filter(name=name)
        if self.instance.pk:
            duplicate = duplicate.exclude(pk=self.instance.pk)
        if duplicate.exists():
            msg = "A Tool Type with the name already exists."
            raise forms.ValidationError(msg)
        return name
