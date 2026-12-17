from unittest.mock import patch

from django.contrib.auth import get_user_model
from django.core.exceptions import ValidationError
from django.test import TestCase
from django.urls import reverse

from .models import DomainDetails, IPDetails, ScanHistory, SecurityReport, SSLDetails, URLScan
from .services import LookupFailure, analyze_url, normalize_domain, resolve_public_domain


class URLAnalysisTests(TestCase):
    def test_https_url_without_indicators_is_safe(self):
        result = analyze_url("https://example.com/")

        self.assertEqual(result["risk_score"], 0)
        self.assertEqual(result["risk_level"], URLScan.RiskLevel.SAFE)
        self.assertEqual(result["host"], "example.com")

    def test_suspicious_patterns_increase_risk_score(self):
        result = analyze_url("http://198.51.100.10/login/verify")

        self.assertEqual(result["risk_level"], URLScan.RiskLevel.HIGH)
        self.assertGreaterEqual(result["risk_score"], 50)
        self.assertGreaterEqual(len(result["indicators"]), 3)

    def test_non_http_scheme_is_rejected(self):
        with self.assertRaises(ValidationError):
            analyze_url("javascript:alert(1)")

    def test_user_information_is_detected_but_not_saved_in_url(self):
        result = analyze_url("https://user:secret@example.com/")

        self.assertIn("user information", result["indicators"][0])
        self.assertNotIn("secret", result["url"])
        self.assertNotIn("user@", result["url"])

    def test_domain_normalization_accepts_scheme_and_trailing_dot(self):
        self.assertEqual(normalize_domain("https://example.com./"), "example.com")

    @patch("scanner.services.socket.getaddrinfo")
    def test_private_dns_addresses_are_not_returned(self, getaddrinfo):
        getaddrinfo.return_value = [
            (2, 1, 6, "", ("127.0.0.1", 0)),
        ]

        with self.assertRaises(LookupFailure):
            resolve_public_domain("example.com")


class ScannerWorkflowTests(TestCase):
    def setUp(self):
        self.user = get_user_model().objects.create_user(
            username="scanner-user",
            password="Secure-test-Password-91",
        )
        self.client.force_login(self.user)

    def test_tool_pages_require_login_and_render(self):
        for route_name in ("dashboard", "scanner", "domain", "ssl", "iplookup", "history"):
            with self.subTest(page=route_name):
                response = self.client.get(reverse(route_name))
                self.assertEqual(response.status_code, 200)

    def test_url_scan_saves_result_and_history(self):
        response = self.client.post(
            reverse("scanner"),
            {"url": "https://example.com/account"},
        )

        scan = URLScan.objects.get(user=self.user)
        self.assertRedirects(response, reverse("scan_detail", args=[scan.pk]))
        self.assertEqual(scan.risk_level, URLScan.RiskLevel.SUSPICIOUS)
        self.assertEqual(ScanHistory.objects.filter(user=self.user).count(), 1)

    def test_invalid_url_does_not_create_scan(self):
        response = self.client.post(
            reverse("scanner"),
            {"url": "javascript:alert(1)"},
        )

        self.assertEqual(response.status_code, 200)
        self.assertFalse(URLScan.objects.filter(user=self.user).exists())
        self.assertContains(response, "valid HTTP or HTTPS URL")

    @patch("scanner.views.resolve_public_domain", return_value=["93.184.216.34"])
    def test_domain_lookup_saves_public_dns_result(self, resolve_domain):
        response = self.client.post(reverse("domain"), {"domain": "example.com"})

        self.assertEqual(response.status_code, 200)
        details = DomainDetails.objects.get(user=self.user)
        self.assertEqual(details.ip_addresses, ["93.184.216.34"])
        resolve_domain.assert_called_once_with("example.com")

    @patch(
        "scanner.views.check_public_tls",
        return_value={
            "is_valid": True,
            "issuer": "CN=Test CA",
            "expires_at": None,
            "error_message": "",
        },
    )
    def test_ssl_check_saves_certificate_result(self, check_tls):
        response = self.client.post(reverse("ssl"), {"domain": "example.com"})

        self.assertEqual(response.status_code, 200)
        self.assertTrue(SSLDetails.objects.get(user=self.user).is_valid)
        check_tls.assert_called_once_with("example.com")

    def test_ip_lookup_is_local_and_saves_address_classification(self):
        response = self.client.post(
            reverse("iplookup"),
            {"address": "203.0.113.10"},
        )

        self.assertEqual(response.status_code, 200)
        self.assertFalse(IPDetails.objects.get(user=self.user).is_public)

    def test_user_cannot_view_another_users_scan(self):
        other_user = get_user_model().objects.create_user(
            username="other-user",
            password="Secure-test-Password-92",
        )
        scan = URLScan.objects.create(
            user=other_user,
            submitted_url="https://example.com/",
            host="example.com",
            scheme="https",
            risk_score=0,
            risk_level=URLScan.RiskLevel.SAFE,
        )

        response = self.client.get(reverse("scan_detail", args=[scan.pk]))

        self.assertEqual(response.status_code, 404)

    def test_pdf_report_is_generated_for_owned_scan(self):
        scan = URLScan.objects.create(
            user=self.user,
            submitted_url="https://example.com/",
            host="example.com",
            scheme="https",
            risk_score=0,
            risk_level=URLScan.RiskLevel.SAFE,
            indicators=["No suspicious URL patterns were detected."],
        )

        response = self.client.post(reverse("download_report", args=[scan.pk]))

        self.assertEqual(response.status_code, 200)
        self.assertEqual(response["Content-Type"], "application/pdf")
        self.assertTrue(response.content.startswith(b"%PDF"))
        self.assertTrue(SecurityReport.objects.filter(scan=scan, user=self.user).exists())
