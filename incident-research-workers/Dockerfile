FROM python:3.13-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PIP_NO_CACHE_DIR=1
WORKDIR /app
COPY incident-research-workers/worker.py /app/worker.py
RUN useradd --system --uid 10001 --no-create-home worker
USER 10001:10001
ENTRYPOINT ["python", "/app/worker.py"]
