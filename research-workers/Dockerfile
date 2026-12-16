FROM python:3.13-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /app
COPY research-workers/incident_worker.py /app/incident_worker.py
USER 10001:10001
ENTRYPOINT ["python", "/app/incident_worker.py"]
