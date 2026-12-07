# The image the organisers built and ran for the final of AIM Hackathon 5 (unchanged except for this comment).
# Contract: configuration comes only from the environment (ARENA_BASE_URL, ARENA_API_KEY, OPENROUTER_BASE_URL,
# OPENROUTER_API_KEY, ARENA_RUN_KIND). Runs to completion; the organisers stopped it after 30 minutes.
# Python only, no model or OCR libraries; dev tools (scengen/, tools_dev/) stay out of the image (.dockerignore).
#
#   docker build -t ait-muggingface-agent .
#   docker run --rm --env-file .env -e ARENA_RUN_KIND=dev ait-muggingface-agent --level 1 --limit 6
FROM python:3.12-slim-bookworm

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PIP_NO_CACHE_DIR=1 \
    UV_NO_CACHE=1 \
    UV_LINK_MODE=copy \
    UV_PYTHON_DOWNLOADS=never \
    UV_PROJECT_ENVIRONMENT=/app/.venv \
    PATH="/app/.venv/bin:${PATH}"

RUN pip install -q uv==0.9.11 && useradd --create-home --uid 10001 harness && mkdir /app && chown harness:harness /app

# Everything below runs as the non-root user; /app stays writable (runs/, .cache/).
USER harness
WORKDIR /app
COPY --chown=harness:harness . .
RUN uv sync --frozen --no-dev --no-install-project

ENTRYPOINT ["python", "main.py"]
CMD []
