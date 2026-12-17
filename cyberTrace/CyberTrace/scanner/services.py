import ipaddress
import re
import socket
import ssl
from datetime import datetime, timezone
from urllib.parse import urlsplit, urlunsplit

from django.core.exceptions import ValidationError
from django.core.validators import URLValidator

from .models import URLScan


class LookupFailure(Exception):
    pass


SUSPICIOUS_KEYWORDS = (
    "account",
    "banking",
    "confirm",
    "gift",
    "invoice",
    "login",
    "password",
    "payment",
    "recover",
    "secure",
    "update",
    "verify",
    "wallet",
)
SHORTENER_DOMAINS = {
    "bit.ly",
    "cutt.ly",
    "is.gd",
    "rb.gy",
    "t.co",
    "tinyurl.com",
}
DOMAIN_PATTERN = re.compile(
    r"(?=.{1,253}\Z)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}\Z"
)


def analyze_url(value):
    raw_url = value.strip()
    if "://" not in raw_url:
        raw_url = f"https://{raw_url}"
    try:
        URLValidator(schemes=["http", "https"])(raw_url)
    except ValidationError as exc:
        raise ValidationError("Enter a valid HTTP or HTTPS URL.") from exc

    parts = urlsplit(raw_url)
    if not parts.hostname:
        raise ValidationError("The URL must include a hostname.")

    hostname = parts.hostname.encode("idna").decode("ascii").lower()
    score = 0
    indicators = []

    def flag(points, message):
        nonlocal score
        score += points
        indicators.append(message)

    try:
        ipaddress.ip_address(hostname)
    except ValueError:
        pass
    else:
        flag(30, "The URL uses a raw IP address instead of a domain name.")

    if "xn--" in hostname:
        flag(25, "The hostname contains an internationalized (punycode) label.")
    if parts.username is not None or parts.password is not None:
        flag(35, "The URL embeds user information before the hostname.")
    if parts.scheme.lower() == "http":
        flag(10, "The URL uses unencrypted HTTP.")

    labels = hostname.split(".")
    if len(labels) >= 5:
        flag(10, "The hostname has an unusually large number of subdomains.")
    if hostname in SHORTENER_DOMAINS:
        flag(20, "The hostname is a known link-shortening service.")

    text_to_check = f"{hostname}{parts.path}{parts.query}".lower()
    found_keywords = [word for word in SUSPICIOUS_KEYWORDS if word in text_to_check]
    if found_keywords:
        flag(
            min(30, 20 + 10 * (len(found_keywords) - 1)),
            "The URL contains sensitive-action terms: "
            + ", ".join(found_keywords[:3])
            + ".",
        )

    try:
        port = parts.port
    except ValueError as exc:
        raise ValidationError("The URL contains an invalid port.") from exc
    standard_port = 80 if parts.scheme.lower() == "http" else 443
    if port is not None and port != standard_port:
        flag(10, "The URL uses a non-standard port.")
    if len(raw_url) > 160:
        flag(10, "The URL is unusually long.")

    score = min(score, 100)
    if score >= 50:
        level = URLScan.RiskLevel.HIGH
    elif score >= 20:
        level = URLScan.RiskLevel.SUSPICIOUS
    else:
        level = URLScan.RiskLevel.SAFE

    safe_hostname = f"[{hostname}]" if ":" in hostname else hostname
    safe_netloc = f"{safe_hostname}:{port}" if port is not None else safe_hostname
    normalized = urlunsplit(
        (parts.scheme.lower(), safe_netloc, parts.path or "/", parts.query, "")
    )
    return {
        "url": normalized,
        "host": hostname,
        "scheme": parts.scheme.lower(),
        "risk_score": score,
        "risk_level": level,
        "indicators": indicators or ["No suspicious URL patterns were detected."],
    }


def normalize_domain(value):
    domain = value.strip().lower()
    if "://" in domain:
        parts = urlsplit(domain)
        if parts.path not in ("", "/") or parts.query or parts.fragment:
            raise ValidationError("Enter a domain only, without a path or query.")
        if parts.username is not None or parts.password is not None:
            raise ValidationError("Enter a domain without user information.")
        try:
            if parts.port is not None:
                raise ValidationError("Enter a domain without a port.")
        except ValueError as exc:
            raise ValidationError("Enter a valid domain without a port.") from exc
        domain = parts.hostname or ""
    domain = domain.rstrip(".")
    if ":" in domain or "/" in domain or "@" in domain:
        raise ValidationError("Enter a domain name without a port or path.")
    try:
        domain = domain.encode("idna").decode("ascii")
    except UnicodeError as exc:
        raise ValidationError("Enter a valid internationalized domain name.") from exc
    if not DOMAIN_PATTERN.fullmatch(domain):
        raise ValidationError("Enter a valid public domain name, such as example.com.")
    return domain


def resolve_public_domain(domain):
    try:
        records = socket.getaddrinfo(
            domain,
            None,
            family=socket.AF_UNSPEC,
            type=socket.SOCK_STREAM,
        )
    except socket.gaierror as exc:
        raise LookupFailure("DNS lookup failed; check the domain and try again.") from exc

    addresses = sorted({record[4][0] for record in records})
    public_addresses = []
    for address in addresses:
        parsed = ipaddress.ip_address(address)
        if parsed.is_global:
            public_addresses.append(str(parsed))
    if not public_addresses:
        raise LookupFailure("The domain did not resolve to a public IP address.")
    return public_addresses[:8]


def check_public_tls(domain):
    addresses = resolve_public_domain(domain)
    errors = []
    context = ssl.create_default_context()

    for address in addresses:
        try:
            with socket.create_connection((address, 443), timeout=5) as raw_socket:
                with context.wrap_socket(raw_socket, server_hostname=domain) as tls_socket:
                    certificate = tls_socket.getpeercert()
            issuer = ", ".join(
                f"{key}={value}"
                for group in certificate.get("issuer", ())
                for key, value in group
            )
            expiry = certificate.get("notAfter")
            expires_at = (
                datetime.fromtimestamp(ssl.cert_time_to_seconds(expiry), tz=timezone.utc)
                if expiry
                else None
            )
            return {
                "is_valid": True,
                "issuer": issuer,
                "expires_at": expires_at,
                "error_message": "",
            }
        except ssl.SSLCertVerificationError:
            errors.append("The certificate could not be verified by the system trust store.")
        except (OSError, ssl.SSLError, TimeoutError):
            errors.append("A secure TLS connection could not be established.")

    return {
        "is_valid": False,
        "issuer": "",
        "expires_at": None,
        "error_message": errors[0] if errors else "No public address could be checked.",
    }
