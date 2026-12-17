from django import forms
from django.contrib.auth.forms import UserCreationForm
from django.contrib.auth.models import User


class RegistrationForm(UserCreationForm):
    email = forms.EmailField(required=True)

    class Meta(UserCreationForm.Meta):
        model = User
        fields = ("username", "email")


class AnalysisForm(forms.Form):
    text = forms.CharField(
        max_length=5000,
        widget=forms.Textarea(attrs={"rows": 8, "class": "form-control", "placeholder": "Paste a message or transcript here..."}),
    )
    save_content = forms.BooleanField(required=False)

    def __init__(self, *args, detection_type="sms", **kwargs):
        super().__init__(*args, **kwargs)
        if detection_type == "url":
            self.fields["text"].label = "URL to inspect"
            self.fields["text"].widget.attrs.update({"rows": 2, "placeholder": "example.in/path"})
        elif detection_type == "call":
            self.fields["text"].label = "Call transcript"
            self.fields["text"].widget.attrs["placeholder"] = "Paste a manually entered call transcript..."