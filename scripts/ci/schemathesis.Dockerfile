FROM python:3.12-slim@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016
WORKDIR /work
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1
# Pin hypothesis alongside schemathesis 3.39.16 (matches backend/requirements-dev-lock.txt):
# newer Hypothesis 6.x releases removed internal hypothesis.internal.conjecture.utils.many
# still referenced by schemathesis 3.39.x / hypothesis-jsonschema during strategy generation.
RUN pip install --no-cache-dir --default-timeout=60 --retries=5 \
        "schemathesis==3.39.16" \
        "hypothesis==6.170.24" \
    && useradd -m fuzzuser
USER fuzzuser
ENTRYPOINT ["st"]
