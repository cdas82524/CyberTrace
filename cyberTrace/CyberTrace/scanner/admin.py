from django.contrib import admin

from .models import DomainDetails, IPDetails, SSLDetails, ScanHistory, SecurityReport, URLScan


@admin.register(URLScan)
class URLScanAdmin(admin.ModelAdmin):
    list_display = ("host", "user", "risk_level", "risk_score", "created_at")
    list_filter = ("risk_level", "scheme", "created_at")
    search_fields = ("host", "submitted_url", "user__username")


@admin.register(DomainDetails)
class DomainDetailsAdmin(admin.ModelAdmin):
    list_display = ("domain", "user", "checked_at")
    search_fields = ("domain", "user__username")


@admin.register(SSLDetails)
class SSLDetailsAdmin(admin.ModelAdmin):
    list_display = ("domain", "user", "is_valid", "expires_at", "checked_at")
    list_filter = ("is_valid", "checked_at")
    search_fields = ("domain", "user__username")


@admin.register(IPDetails)
class IPDetailsAdmin(admin.ModelAdmin):
    list_display = ("address", "user", "is_public", "checked_at")
    list_filter = ("is_public", "checked_at")
    search_fields = ("address", "user__username")


@admin.register(ScanHistory)
class ScanHistoryAdmin(admin.ModelAdmin):
    list_display = ("event_type", "summary", "user", "created_at")
    list_filter = ("event_type", "created_at")
    search_fields = ("summary", "user__username")


@admin.register(SecurityReport)
class SecurityReportAdmin(admin.ModelAdmin):
    list_display = ("scan", "user", "created_at")
    search_fields = ("scan__host", "user__username")
