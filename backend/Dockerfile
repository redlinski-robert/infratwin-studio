FROM python:3.13-slim@sha256:168d3a5d10f2152f8e8d77b6843ac82c22a846cfefeef7afdf9aa630404e82a7
WORKDIR /app
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1
RUN apt-get update \
    && apt-get install --no-install-recommends -y --only-upgrade \
        libssl3t64 \
        libzstd1 \
        openssl \
        openssl-provider-legacy \
    && rm -rf /var/lib/apt/lists/*
COPY requirements-lock.txt .
RUN pip install --no-cache-dir --default-timeout=60 --retries=5 --require-hashes --no-deps -r requirements-lock.txt \
    && useradd -m appuser
COPY alembic.ini ./
COPY app ./app
COPY migrations ./migrations
COPY registry ./registry
COPY templates ./templates
USER appuser
EXPOSE 8000
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000", "--no-access-log"]
