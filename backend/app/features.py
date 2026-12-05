import ipaddress
import math
import re
from collections import Counter
from urllib.parse import SplitResult, urlsplit, urlunsplit

import numpy as np
from sklearn.base import BaseEstimator, TransformerMixin

LABELS = ("benign", "phishing", "malicious")
SUSPICIOUS_TERMS = (
    "account",
    "auth",
    "bank",
    "confirm",
    "free",
    "login",
    "password",
    "secure",
    "signin",
    "update",
    "verify",
)
FEATURE_NAMES = (
    "url_length",
    "host_length",
    "path_length",
    "query_length",
    "dot_count",
    "hyphen_count",
    "at_count",
    "question_count",
    "ampersand_count",
    "equals_count",
    "underscore_count",
    "percent_count",
    "digit_ratio",
    "subdomain_count",
    "is_ip_host",
    "uses_https",
    "suspicious_term_count",
    "domain_entropy",
    "path_depth",
    "has_nonstandard_port",
)


def normalize_url(value: str) -> SplitResult:
    value = value.strip()
    if not value:
        raise ValueError("URL must not be blank")
    if len(value) > 2048:
        raise ValueError("URL must be 2048 characters or fewer")
    scheme_match = re.match(r"^([A-Za-z][A-Za-z0-9+.-]*):", value)
    if scheme_match and scheme_match.group(1).lower() not in ("http", "https"):
        raise ValueError("Only HTTP and HTTPS URLs are supported")
    candidate = value if re.match(r"^[A-Za-z][A-Za-z0-9+.-]*://", value) else f"https://{value}"
    try:
        parsed = urlsplit(candidate)
        hostname = parsed.hostname
        port = parsed.port
    except ValueError as exc:
        raise ValueError("URL is malformed") from exc

    if parsed.scheme.lower() not in ("http", "https"):
        raise ValueError("Only HTTP and HTTPS URLs are supported")
    if not hostname or any(char.isspace() for char in hostname):
        raise ValueError("URL must include a valid host")
    if parsed.username is not None or parsed.password is not None:
        raise ValueError("URLs containing embedded credentials are not accepted")

    try:
        host = hostname.encode("idna").decode("ascii").lower()
    except UnicodeError as exc:
        raise ValueError("URL host is invalid") from exc
    if ":" in host:
        host = f"[{host}]"
    netloc = host if port is None else f"{host}:{port}"
    normalized = urlsplit(urlunsplit((parsed.scheme.lower(), netloc, parsed.path or "/", parsed.query, parsed.fragment)))
    return normalized


def sanitized_origin(parsed: SplitResult) -> str:
    return f"{parsed.scheme}://{parsed.netloc}"


def _entropy(value: str) -> float:
    if not value:
        return 0.0
    counts = Counter(value.lower())
    return -sum((count / len(value)) * math.log2(count / len(value)) for count in counts.values())


def lexical_features(url: str) -> list[float]:
    parsed = normalize_url(url)
    host = parsed.hostname or ""
    try:
        ipaddress.ip_address(host)
        is_ip = 1.0
    except ValueError:
        is_ip = 0.0

    host_parts = host.split(".")
    try:
        port = parsed.port
    except ValueError:
        port = None
    nonstandard_port = float(port is not None and port not in (80, 443))
    digit_count = sum(character.isdigit() for character in url)
    return [
        float(len(url)),
        float(len(host)),
        float(len(parsed.path)),
        float(len(parsed.query)),
        float(url.count(".")),
        float(url.count("-")),
        float(url.count("@")),
        float(url.count("?")),
        float(url.count("&")),
        float(url.count("=")),
        float(url.count("_")),
        float(url.count("%")),
        digit_count / max(len(url), 1),
        float(max(len(host_parts) - 2, 0)),
        is_ip,
        float(parsed.scheme == "https"),
        float(sum(term in url.lower() for term in SUSPICIOUS_TERMS)),
        _entropy(host),
        float(sum(bool(segment) for segment in parsed.path.split("/"))),
        nonstandard_port,
    ]


class LexicalFeatureExtractor(BaseEstimator, TransformerMixin):
    def fit(self, _x: object, _y: object = None) -> "LexicalFeatureExtractor":
        return self

    def transform(self, values: object) -> np.ndarray:
        return np.asarray([lexical_features(str(value)) for value in values], dtype=np.float32)
