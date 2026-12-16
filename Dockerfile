# syntax=docker/dockerfile:1

FROM python:3.12-slim@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016 AS builder

ENV PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

WORKDIR /build

COPY pyproject.toml uv.lock README.md LICENSE ./
COPY src ./src

RUN pip install --no-cache-dir uv==0.13.7 \
    && mkdir -p /dist \
    && uv export --frozen --no-dev --no-emit-project --format requirements-txt -o /dist/requirements.txt \
    && uv build --wheel --out-dir /dist


FROM python:3.12-slim@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016 AS runtime

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

RUN groupadd --gid 10001 cloudsentinel \
    && useradd --uid 10001 --gid 10001 --create-home --home-dir /home/cloudsentinel cloudsentinel

WORKDIR /app

COPY --from=builder /dist/requirements.txt /tmp/requirements.txt
COPY --from=builder /dist/*.whl /tmp/
RUN pip install --no-cache-dir --require-hashes --no-deps -r /tmp/requirements.txt \
    && pip install --no-cache-dir --no-deps /tmp/*.whl \
    && rm -rf /tmp/*.whl /tmp/requirements.txt

USER 10001:10001

ENTRYPOINT ["sentinel"]
CMD ["--help"]
