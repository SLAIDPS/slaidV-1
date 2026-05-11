"""ML model information and hot-reload (LSTM AE + GBM stack)."""
from __future__ import annotations

from fastapi import APIRouter, Depends, Request

from central.config import MODEL_DIR
from central.middleware.rbac import require_permission

router = APIRouter(tags=["ml-model"])


@router.get("/api/v1/ml-model")
async def get_ml_model_info(request: Request):
    ml = request.app.state.runtime.ml_engine
    health = ml.get_health_report() if hasattr(ml, "get_health_report") else {"status": "unknown"}
    return {
        "model_type": "LSTM Autoencoder + GBM",
        "model_dir": str(MODEL_DIR),
        "health": health,
    }


@router.post("/api/v1/ml-model/reload")
async def reload_ml_models(
    request: Request,
    _user=Depends(require_permission("M1")),
):
    """Reload scaler, encoders, GBM, Keras AE, and stats.json from SLAID_MODEL_DIR."""
    rt = request.app.state.runtime
    health = rt.ml_engine.reload_models()
    rt.rule_engine.stats = rt.ml_engine.stats
    return {"status": "reloaded", "health": health}
