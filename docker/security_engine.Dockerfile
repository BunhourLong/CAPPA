# Alpine, not slim: Debian 13 carries High glibc and perl advisories with no fixed package.
FROM python:3.12-alpine@sha256:f78d4aeebc7903c6a445e7480e2d765dc0f67e6d235564e66f1f556172e60612

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

WORKDIR /app

COPY requirements.txt .
RUN --mount=type=cache,target=/root/.cache/pip \
    apk upgrade --no-cache \
    && pip install --no-cache-dir --upgrade "pip==26.3" \
    && rm -f /usr/local/lib/python3.12/ensurepip/_bundled/pip-*.whl \
    && pip install --retries 10 --timeout 120 --no-cache-dir -r requirements.txt

COPY src ./src

CMD ["python", "-m", "src.security_engine.service"]
