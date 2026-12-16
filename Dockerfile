FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /app

COPY pyproject.toml README.md ./
COPY gateway ./gateway
RUN pip install --no-cache-dir . && useradd --create-home --uid 10001 gateway \
    && mkdir -p /data && chown gateway /data

COPY policy.yaml ./policy.yaml
USER gateway

ENV GATEWAY_POLICY_PATH=/app/policy.yaml \
    GATEWAY_AUDIT_PATH=/data/audit.jsonl
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=3s CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8080/healthz')"
CMD ["uvicorn", "gateway.app:app_from_env", "--factory", "--host", "0.0.0.0", "--port", "8080"]
