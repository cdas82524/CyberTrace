from django.conf import settings
from django.db import models


class URLScan(models.Model):
    class RiskLevel(models.TextChoices):
        SAFE = "safe", "Safe"
        SUSPICIOUS = "suspicious", "Suspicious"
        HIGH = "high", "High risk"

    user = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.CASCADE,
        related_name="url_scans",
    )
    submitted_url = models.URLField(max_length=2048)
    host = models.CharField(max_length=253)
    scheme = models.CharField(max_length=8)
    risk_score = models.PositiveSmallIntegerField()
    risk_level = models.CharField(max_length=12, choices=RiskLevel.choices)
    indicators = models.JSONField(default=list)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["-created_at"]

    def __str__(self):
        return f"{self.host} ({self.get_risk_level_display()})"


class DomainDetails(models.Model):
    user = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.CASCADE,
        related_name="domain_lookups",
    )
    domain = models.CharField(max_length=253)
    ip_addresses = models.JSONField(default=list)
    registration_date = models.DateField(null=True, blank=True)
    checked_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["-checked_at"]

    def __str__(self):
        return self.domain


class SSLDetails(models.Model):
    user = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.CASCADE,
        related_name="ssl_checks",
    )
    domain = models.CharField(max_length=253)
    is_valid = models.BooleanField(default=False)
    issuer = models.CharField(max_length=512, blank=True)
    expires_at = models.DateTimeField(null=True, blank=True)
    error_message = models.CharField(max_length=255, blank=True)
    checked_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["-checked_at"]

    def __str__(self):
        return self.domain


class IPDetails(models.Model):
    user = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.CASCADE,
        related_name="ip_lookups",
    )
    address = models.GenericIPAddressField()
    is_public = models.BooleanField(default=False)
    country = models.CharField(max_length=100, blank=True)
    city = models.CharField(max_length=100, blank=True)
    isp = models.CharField(max_length=255, blank=True)
    checked_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["-checked_at"]

    def __str__(self):
        return self.address


class ScanHistory(models.Model):
    class EventType(models.TextChoices):
        URL = "url", "URL scan"
        DOMAIN = "domain", "Domain analysis"
        SSL = "ssl", "SSL check"
        IP = "ip", "IP lookup"

    user = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.CASCADE,
        related_name="scan_history",
    )
    event_type = models.CharField(max_length=12, choices=EventType.choices)
    summary = models.CharField(max_length=2048)
    url_scan = models.ForeignKey(
        URLScan,
        on_delete=models.CASCADE,
        related_name="history_entries",
        null=True,
        blank=True,
    )
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["-created_at"]

    def __str__(self):
        return f"{self.get_event_type_display()}: {self.summary}"


class SecurityReport(models.Model):
    user = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.CASCADE,
        related_name="security_reports",
    )
    scan = models.OneToOneField(
        URLScan,
        on_delete=models.CASCADE,
        related_name="security_report",
    )
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["-created_at"]

    def __str__(self):
        return f"Report for {self.scan.host}"
