from django.urls import path

from . import views

urlpatterns = [
    path("dashboard/", views.dashboard, name="dashboard"),
    path("scanner/", views.url_scanner, name="scanner"),
    path("scanner/<int:scan_id>/", views.scan_detail, name="scan_detail"),
    path("scanner/<int:scan_id>/report.pdf", views.download_report, name="download_report"),
    path("domain/", views.domain_analyzer, name="domain"),
    path("ssl/", views.ssl_checker, name="ssl"),
    path("ip-lookup/", views.ip_lookup, name="iplookup"),
    path("history/", views.scan_history, name="history"),
]
