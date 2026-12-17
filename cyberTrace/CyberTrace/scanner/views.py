import ipaddress
from datetime import timedelta
from io import BytesIO
from xml.sax.saxutils import escape

from django.contrib.auth.decorators import login_required
from django.core.exceptions import ValidationError
from django.db.models import Count, Q
from django.http import HttpResponse
from django.shortcuts import get_object_or_404, redirect, render
from django.core.paginator import Paginator
from django.utils import timezone
from django.views.decorators.http import require_http_methods, require_POST
from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

from .forms import DomainLookupForm, IPLookupForm, SSLCheckForm, URLScanForm
from .models import (
    DomainDetails,
    IPDetails,
    ScanHistory,
    SecurityReport,
    SSLDetails,
    URLScan,
)
from .services import (
    LookupFailure,
    analyze_url,
    check_public_tls,
    normalize_domain,
    resolve_public_domain,
)


@login_required
def dashboard(request):
    scans = URLScan.objects.filter(user=request.user)
    stats = scans.aggregate(
        total=Count("id"),
        safe=Count("id", filter=Q(risk_level=URLScan.RiskLevel.SAFE)),
        suspicious=Count(
            "id", filter=Q(risk_level=URLScan.RiskLevel.SUSPICIOUS)
        ),
        high=Count("id", filter=Q(risk_level=URLScan.RiskLevel.HIGH)),
    )
    today = timezone.localdate()
    start_date = today - timedelta(days=6)
    grouped = (
        scans.filter(created_at__date__gte=start_date)
        .values("created_at__date", "risk_level")
        .annotate(total=Count("id"))
    )
    daily = {}
    for row in grouped:
        day = row["created_at__date"]
        daily.setdefault(day, {}).update({row["risk_level"]: row["total"]})

    chart_labels = []
    chart_safe = []
    chart_suspicious = []
    chart_high = []
    for offset in range(7):
        day = start_date + timedelta(days=offset)
        day_stats = daily.get(day, {})
        chart_labels.append(day.strftime("%b %d"))
        chart_safe.append(day_stats.get(URLScan.RiskLevel.SAFE, 0))
        chart_suspicious.append(day_stats.get(URLScan.RiskLevel.SUSPICIOUS, 0))
        chart_high.append(day_stats.get(URLScan.RiskLevel.HIGH, 0))

    return render(
        request,
        "dashboard.html",
        {
            "stats": stats,
            "chart_labels": chart_labels,
            "chart_safe": chart_safe,
            "chart_suspicious": chart_suspicious,
            "chart_high": chart_high,
            "recent_activity": ScanHistory.objects.filter(user=request.user)[:8],
        },
    )


@login_required
@require_http_methods(["GET", "POST"])
def url_scanner(request):
    result = None
    if request.method == "POST":
        form = URLScanForm(request.POST)
        if form.is_valid():
            try:
                result = analyze_url(form.cleaned_data["url"])
            except ValidationError as exc:
                form.add_error("url", exc)
            else:
                scan = URLScan.objects.create(
                    user=request.user,
                    submitted_url=result["url"],
                    host=result["host"],
                    scheme=result["scheme"],
                    risk_score=result["risk_score"],
                    risk_level=result["risk_level"],
                    indicators=result["indicators"],
                )
                ScanHistory.objects.create(
                    user=request.user,
                    event_type=ScanHistory.EventType.URL,
                    summary=result["url"],
                    url_scan=scan,
                )
                return redirect("scan_detail", scan_id=scan.pk)
    else:
        form = URLScanForm()
    return render(request, "scanner.html", {"form": form, "result": result})


@login_required
def scan_detail(request, scan_id):
    scan = get_object_or_404(URLScan, pk=scan_id, user=request.user)
    return render(request, "report.html", {"scan": scan})


@login_required
@require_http_methods(["GET", "POST"])
def domain_analyzer(request):
    result = None
    if request.method == "POST":
        form = DomainLookupForm(request.POST)
        if form.is_valid():
            try:
                domain = normalize_domain(form.cleaned_data["domain"])
                addresses = resolve_public_domain(domain)
            except (LookupFailure, ValidationError) as exc:
                form.add_error("domain", str(exc))
            else:
                result = DomainDetails.objects.create(
                    user=request.user,
                    domain=domain,
                    ip_addresses=addresses,
                )
                ScanHistory.objects.create(
                    user=request.user,
                    event_type=ScanHistory.EventType.DOMAIN,
                    summary=domain,
                )
    else:
        form = DomainLookupForm()
    return render(request, "domain.html", {"form": form, "result": result})


@login_required
@require_http_methods(["GET", "POST"])
def ssl_checker(request):
    result = None
    if request.method == "POST":
        form = SSLCheckForm(request.POST)
        if form.is_valid():
            try:
                domain = normalize_domain(form.cleaned_data["domain"])
                checked = check_public_tls(domain)
            except (LookupFailure, ValidationError) as exc:
                form.add_error("domain", str(exc))
            else:
                result = SSLDetails.objects.create(
                    user=request.user,
                    domain=domain,
                    **checked,
                )
                ScanHistory.objects.create(
                    user=request.user,
                    event_type=ScanHistory.EventType.SSL,
                    summary=domain,
                )
    else:
        form = SSLCheckForm()
    return render(request, "ssl.html", {"form": form, "result": result})


@login_required
@require_http_methods(["GET", "POST"])
def ip_lookup(request):
    result = None
    if request.method == "POST":
        form = IPLookupForm(request.POST)
        if form.is_valid():
            address = form.cleaned_data["address"]
            parsed = ipaddress.ip_address(address)
            result = IPDetails.objects.create(
                user=request.user,
                address=address,
                is_public=parsed.is_global,
            )
            ScanHistory.objects.create(
                user=request.user,
                event_type=ScanHistory.EventType.IP,
                summary=address,
            )
    else:
        form = IPLookupForm()
    return render(request, "iplookup.html", {"form": form, "result": result})


@login_required
def scan_history(request):
    activity_page = Paginator(
        ScanHistory.objects.filter(user=request.user),
        25,
    ).get_page(request.GET.get("page"))
    return render(
        request,
        "history.html",
        {
            "activity_page": activity_page,
        },
    )


@login_required
@require_POST
def download_report(request, scan_id):
    scan = get_object_or_404(URLScan, pk=scan_id, user=request.user)
    SecurityReport.objects.get_or_create(user=request.user, scan=scan)

    buffer = BytesIO()
    document = SimpleDocTemplate(
        buffer,
        pagesize=A4,
        rightMargin=20 * mm,
        leftMargin=20 * mm,
        topMargin=20 * mm,
        bottomMargin=20 * mm,
        title=f"CyberTrace report - {scan.host}",
    )
    styles = getSampleStyleSheet()
    elements = [
        Paragraph("CyberTrace Security Report", styles["Title"]),
        Spacer(1, 8 * mm),
        Paragraph("URL analysis (local pattern checks only)", styles["Heading2"]),
        Spacer(1, 3 * mm),
    ]
    rows = [
        ["Scanned URL", escape(scan.submitted_url)],
        ["Hostname", escape(scan.host)],
        ["Risk level", escape(scan.get_risk_level_display())],
        ["Risk score", f"{scan.risk_score}/100"],
        [
            "Scanned at",
            timezone.localtime(scan.created_at).strftime("%Y-%m-%d %H:%M %Z"),
        ],
    ]
    table = Table(rows, colWidths=[35 * mm, 125 * mm], repeatRows=0)
    table.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (0, -1), colors.HexColor("#eee9f8")),
                ("TEXTCOLOR", (0, 0), (-1, -1), colors.HexColor("#202033")),
                ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#c9c4d5")),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("PADDING", (0, 0), (-1, -1), 7),
            ]
        )
    )
    elements.extend([table, Spacer(1, 8 * mm), Paragraph("Indicators", styles["Heading2"])])
    for indicator in scan.indicators:
        elements.append(Paragraph(f"- {escape(indicator)}", styles["BodyText"]))
        elements.append(Spacer(1, 2 * mm))
    elements.extend(
        [
            Spacer(1, 5 * mm),
            Paragraph(
                "This report evaluates URL structure only. It does not visit the URL, "
                "verify the site's content, or guarantee that a site is safe.",
                styles["Italic"],
            ),
        ]
    )
    document.build(elements)

    response = HttpResponse(buffer.getvalue(), content_type="application/pdf")
    response["Content-Disposition"] = (
        f'attachment; filename="cybertrace-report-{scan.pk}.pdf"'
    )
    return response
