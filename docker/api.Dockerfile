# ── React UI (frontend/) ─────────────────────────────────────────────────────
FROM node:24-slim AS frontend

WORKDIR /frontend

COPY frontend/package.json frontend/package-lock.json ./
RUN --mount=type=cache,target=/root/.npm \
    npm ci --no-audit --no-fund

COPY frontend/ ./
RUN npm run build

# ── FastAPI ──────────────────────────────────────────────────────────────────
# Alpine, not slim: Debian 13 carries High glibc and perl advisories with no fixed package.
FROM python:3.12-alpine@sha256:3ed2b2d6f92e4b4fce1ae0ea0e6759f05799626387ec288962e947565ab7d3dc

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

WORKDIR /app

COPY requirements.txt .
RUN --mount=type=cache,target=/root/.cache/pip \
    apk upgrade --no-cache \
    && pip install --no-cache-dir --upgrade "pip==26.3" \
    && rm -f /usr/local/lib/python3.12/ensurepip/_bundled/pip-*.whl \
    && pip install --no-cache-dir -r requirements.txt

COPY src ./src
# Served by src/api/main.py (FRONTEND_DIST_DIR default).
COPY --from=frontend /frontend/dist ./frontend/dist

CMD ["uvicorn", "src.api.main:app", "--host", "0.0.0.0", "--port", "8000"]
