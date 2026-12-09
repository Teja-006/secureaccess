from contextlib import asynccontextmanager
from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from app.core.config import settings, startup_problems
from app.database.mongo import connect_db, close_db
from app.api import auth, users, vault, mfa, dashboard, events, restaurant_review

@asynccontextmanager
async def lifespan(app: FastAPI):
    problems = startup_problems(settings)
    if problems and settings.is_production:
        # Refuse to run an internet-facing admin console with unsafe settings.
        raise RuntimeError("Unsafe configuration:\n - " + "\n - ".join(problems))
    for problem in problems:
        print(f"WARNING: {problem}")
    connect_db()
    yield
    close_db()

_prod = settings.is_production
app = FastAPI(
    title="SecureAccess API",
    version="1.1.0",
    description="Identity and security management console, including admin review of Food Atlas restaurant submissions",
    lifespan=lifespan,
    # Interactive API docs would advertise every admin route to the internet.
    docs_url=None if _prod else "/docs",
    redoc_url=None if _prod else "/redoc",
    openapi_url=None if _prod else "/openapi.json",
)
origins = [x.strip() for x in settings.cors_origins.split(",") if x.strip()]
app.add_middleware(CORSMiddleware, allow_origins=origins, allow_credentials=True, allow_methods=["GET","POST","PATCH","DELETE","OPTIONS"], allow_headers=["Authorization","Content-Type"])

@app.middleware("http")
async def security_headers(request: Request, call_next):
    response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    response.headers["Cache-Control"] = "no-store" if request.url.path.startswith(("/api/auth", "/api/restaurant-review")) else "no-cache"
    return response

@app.exception_handler(Exception)
async def generic_exception_handler(request: Request, exc: Exception):
    # Keep server details in server logs; don't leak exception content to clients.
    print(f"Unhandled application error: {type(exc).__name__}")
    return JSONResponse(status_code=500, content={"detail": "Internal server error"})

@app.get("/api/health")
def health():
    return {"status": "ok", "application": "SecureAccess", "mode": "local-simulator"}

app.include_router(auth.router)
app.include_router(users.router)
app.include_router(vault.router)
app.include_router(mfa.router)
app.include_router(dashboard.router)
app.include_router(events.router)
app.include_router(restaurant_review.router)
