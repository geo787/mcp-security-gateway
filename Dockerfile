FROM python:3.12-slim AS base
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PIP_NO_CACHE_DIR=1
WORKDIR /app

COPY requirements.txt .
RUN pip install -r requirements.txt

COPY mcp_gateway ./mcp_gateway
RUN useradd --system --uid 10001 --no-create-home gateway \
    && mkdir -p /var/log/gateway && chown gateway /var/log/gateway
USER gateway

EXPOSE 8080
HEALTHCHECK --interval=15s --timeout=3s --retries=3 \
  CMD python -c "import urllib.request,sys; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8080/healthz', timeout=2).status==200 else 1)"

CMD ["uvicorn", "mcp_gateway.main:create_app", "--factory", "--host", "0.0.0.0", "--port", "8080"]
