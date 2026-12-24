FROM ghcr.io/astral-sh/uv:0.14.0 AS uv
FROM python:3.15-alpine3.25 AS base
RUN apk upgrade --no-cache

FROM base AS build
COPY --from=uv /uv /usr/local/bin/uv
ENV UV_PYTHON_DOWNLOADS=never UV_LINK_MODE=copy
WORKDIR /app

COPY pyproject.toml uv.lock ./
RUN uv sync --locked --no-dev --no-install-project --no-editable
COPY src ./src
RUN uv sync --locked --no-dev --no-editable

FROM base AS runtime
WORKDIR /app
# Package installation happens in the build stage.
RUN python -m pip uninstall --yes pip \
    && rm -rf /usr/local/lib/python3.15/ensurepip
COPY --from=build /app/.venv /app/.venv

USER 10001:10001
EXPOSE 8000
CMD ["/app/.venv/bin/ksc-mcp", "--host", "0.0.0.0", "--port", "8000"]
