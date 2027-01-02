FROM python:3.12-slim@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016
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
COPY case_studies ./case_studies
USER appuser
EXPOSE 8000
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000", "--no-access-log"]
