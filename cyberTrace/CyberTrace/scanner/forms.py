import ipaddress

from django import forms
from django.core.exceptions import ValidationError


class URLScanForm(forms.Form):
    url = forms.CharField(
        max_length=2048,
        widget=forms.URLInput(
            attrs={
                "placeholder": "https://example.com/path",
                "autocomplete": "url",
            }
        ),
    )


class DomainLookupForm(forms.Form):
    domain = forms.CharField(
        max_length=253,
        widget=forms.TextInput(
            attrs={"placeholder": "example.com", "autocomplete": "off"}
        ),
    )


class SSLCheckForm(DomainLookupForm):
    pass


class IPLookupForm(forms.Form):
    address = forms.CharField(
        max_length=45,
        widget=forms.TextInput(
            attrs={"placeholder": "203.0.113.10", "autocomplete": "off"}
        ),
    )

    def clean_address(self):
        address = self.cleaned_data["address"].strip()
        try:
            return str(ipaddress.ip_address(address))
        except ValueError as exc:
            raise ValidationError("Enter a valid IPv4 or IPv6 address.") from exc
