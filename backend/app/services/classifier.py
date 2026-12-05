from functools import lru_cache
from pathlib import Path

import joblib

from app.config import settings
from app.features import LABELS, normalize_url


class ModelNotReadyError(RuntimeError):
    pass


@lru_cache(maxsize=1)
def _load_model(model_path: str, modified_at: float):
    del modified_at
    path = Path(model_path)
    if not path.is_file():
        raise ModelNotReadyError("No trained model is installed")
    return joblib.load(path)


def classify_url(url: str) -> tuple[str, float]:
    parsed = normalize_url(url)
    try:
        model = _load_model(str(settings.model_path), settings.model_path.stat().st_mtime)
    except FileNotFoundError as exc:
        raise ModelNotReadyError("No trained model is installed") from exc
    probabilities = model.predict_proba([parsed.geturl()])[0]
    classes = list(model.classes_)
    best_index = int(probabilities.argmax())
    label = str(classes[best_index])
    if label not in LABELS:
        raise RuntimeError(f"Trained model returned unsupported label: {label}")
    return label, float(probabilities[best_index])
