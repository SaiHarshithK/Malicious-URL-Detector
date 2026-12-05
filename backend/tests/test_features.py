import pytest
from sklearn.base import clone

from app.config import settings
from app.features import FEATURE_NAMES, LexicalFeatureExtractor, lexical_features, normalize_url, sanitized_origin
from app.train import train


def test_normalize_url_adds_https_and_lowercases_host():
    parsed = normalize_url("Example.COM/path")

    assert parsed.geturl() == "https://example.com/path"


def test_rejects_non_http_schemes_and_embedded_credentials():
    with pytest.raises(ValueError, match="Only HTTP and HTTPS"):
        normalize_url("javascript:alert(1)")
    with pytest.raises(ValueError, match="embedded credentials"):
        normalize_url("https://user:pass@example.com/")


def test_ipv4_host_is_detected_and_history_origin_is_sanitized():
    parsed = normalize_url("http://192.0.2.1/login?token=secret#section")
    values = dict(zip(FEATURE_NAMES, lexical_features(parsed.geturl()), strict=True))

    assert values["is_ip_host"] == 1
    assert sanitized_origin(parsed) == "http://192.0.2.1"


def test_lexical_extractor_is_compatible_with_sklearn_cloning():
    extractor = clone(LexicalFeatureExtractor())

    assert extractor.fit_transform(["https://example.org"]).shape == (1, len(FEATURE_NAMES))


def test_training_maps_defacement_and_malware_to_malicious(tmp_path, monkeypatch):
    import pandas as pd

    rows = [
        {
            "url": f"https://{label}{index}.example.org/path/{label}",
            "label": label,
        }
        for label in ("benign", "phishing", "defacement", "malware")
        for index in range(5)
    ]
    dataset = tmp_path / "urls.csv"
    pd.DataFrame(rows).to_csv(dataset, index=False)
    monkeypatch.setattr(settings, "model_path", tmp_path / "model.joblib")
    monkeypatch.setattr(settings, "metrics_path", tmp_path / "metrics.json")

    metrics = train(dataset, max_samples_per_class=10)

    assert metrics["source_class_counts"]["malicious"] == 10
    assert metrics["sampled_class_counts"] == {"benign": 5, "phishing": 5, "malicious": 10}
    assert settings.model_path.is_file()
