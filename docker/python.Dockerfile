# Two images from one file: `parser` holds the engine and scapy, `backend` holds neither.
FROM ghcr.io/astral-sh/uv:0.14.0@sha256:63f073253f2826c7776cfd6072c08003422c4ada0ed87c7edc734ad2358f2c7f AS uv

FROM python:3.14-slim@sha256:6d1ef73b35eb9aa9e2e268517bc82e2e8ec7a74dbac397b46c70b020331084d0 AS build
COPY --from=uv /uv /usr/local/bin/uv
ENV UV_COMPILE_BYTECODE=1 UV_LINK_MODE=copy UV_PYTHON_DOWNLOADS=never UV_NO_CACHE=1
WORKDIR /src
COPY pyproject.toml uv.lock ./
COPY engine/pyproject.toml engine/
COPY testgen/pyproject.toml testgen/
COPY backend/pyproject.toml backend/

FROM build AS build-parser
RUN uv sync --locked --no-dev --no-install-workspace --package packetlab-engine
COPY engine/src engine/src
RUN uv sync --locked --no-dev --no-editable --package packetlab-engine

FROM build AS build-backend
RUN uv sync --locked --no-dev --no-install-workspace --package packetlab-backend
COPY backend/src backend/src
RUN uv sync --locked --no-dev --no-editable --package packetlab-backend

FROM python:3.14-slim@sha256:6d1ef73b35eb9aa9e2e268517bc82e2e8ec7a74dbac397b46c70b020331084d0 AS runtime
ENV PATH=/src/.venv/bin:$PATH PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1

FROM runtime AS parser
RUN groupadd -g 10000 parser && useradd -u 10002 -g 10000 -M -d /nonexistent -s /usr/sbin/nologin parser
COPY --from=build-parser /src/.venv /src/.venv
USER 10002:10000
CMD ["python", "-m", "packetlab_engine.server", "/run/parser/parser.sock"]

FROM runtime AS backend
RUN useradd -u 10001 -U -M -d /nonexistent -s /usr/sbin/nologin backend \
    && install -d -o 10001 -g 10001 -m 0700 /uploads
COPY --from=build-backend /src/.venv /src/.venv
COPY demo/pcaps /demos
USER 10001:10001
CMD ["api"]
