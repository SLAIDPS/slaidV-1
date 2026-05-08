"""SLAID Central Server — FastAPI application entry point."""
from __future__ import annotations
import logging
import ssl
import traceback
from contextlib import asynccontextmanager
from pathlib import Path

import uvicorn
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse
from fastapi.middleware.cors import CORSMiddleware

from central.api.logs import router as logs_router
from central.api.auth import router as auth_router
from central.api.alerts import router as alerts_router
from central.api.agents import router as agents_router
from central.api.commands import router as commands_router
from central.api.users import router as users_router
from central.api.config_mgmt import router as config_router
from central.api.audit_trail import router as audit_router
from central.api.health import router as health_router
from central.api.events import router as events_router
from central.detection import init_engine
from central.config import (
    API_HOST, API_PORT, DB_WORKERS, LOG_LEVEL,
    ML_WORKERS, REQUIRE_CLIENT_CERT, RULE_WORKERS,
    SSL_CA_CERTS, SSL_CERTFILE, SSL_KEYFILE,
)
from central.middleware.rate_limit import RateLimiter
from central.runtime import CentralRuntime

logging.basicConfig(
    level=getattr(logging, LOG_LEVEL.upper(), logging.INFO),
    format="%(asctime)s %(levelname)s %(name)s %(message)s",
)


@asynccontextmanager
async def lifespan(app: FastAPI):
    runtime = CentralRuntime()
    app.state.runtime = runtime
    app.state.queues = runtime.queues
    app.state.store = runtime.store
    app.state.verifier = runtime.verifier
    app.state.events = runtime.events
    app.state.rate_limiter = RateLimiter()
    await runtime.start(rule_workers=RULE_WORKERS, ml_workers=ML_WORKERS, db_workers=DB_WORKERS)
    init_engine()
    yield
    await runtime.stop()


app = FastAPI(title="SLAID Central Server", version="2.0.0", lifespan=lifespan)


@app.exception_handler(Exception)
async def global_exception_handler(request: Request, exc: Exception):
    logging.error("Unhandled exception: %s\n%s", str(exc), traceback.format_exc())
    return JSONResponse(status_code=500, content={"detail": "Internal Server Error", "message": str(exc)})


app.add_middleware(CORSMiddleware, allow_origins=["*"], allow_credentials=True, allow_methods=["*"], allow_headers=["*"])

app.include_router(health_router)
app.include_router(logs_router)
app.include_router(auth_router)
app.include_router(alerts_router)
app.include_router(agents_router)
app.include_router(commands_router)
app.include_router(users_router)
app.include_router(config_router)
app.include_router(audit_router)
app.include_router(events_router)


@app.get("/health")
async def health():
    return {"status": "ok"}


if __name__ == "__main__":
    ssl_kwargs = {}
    if Path(SSL_CERTFILE).exists() and Path(SSL_KEYFILE).exists():
        ssl_kwargs = {"ssl_certfile": SSL_CERTFILE, "ssl_keyfile": SSL_KEYFILE}
        if REQUIRE_CLIENT_CERT:
            ssl_kwargs["ssl_cert_reqs"] = ssl.CERT_REQUIRED
        if SSL_CA_CERTS and Path(SSL_CA_CERTS).exists():
            ssl_kwargs["ssl_ca_certs"] = SSL_CA_CERTS
    uvicorn.run("central.main:app", host=API_HOST, port=API_PORT, reload=False, **ssl_kwargs)