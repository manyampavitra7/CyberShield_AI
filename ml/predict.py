from pathlib import Path

import joblib

MODEL_PATH = Path(__file__).parent / "models" / "message_model.joblib"
_model = None


def probability(text):
    """Chance (0-1) that a message is fraud, or None if no model is trained yet."""
    global _model
    if _model is None:
        if not MODEL_PATH.exists():
            return None
        _model = joblib.load(MODEL_PATH)
    return float(_model.predict_proba([text])[0][1])
