FROM python:3.13-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /app
RUN pip install --no-cache-dir "aiohttp>=3.10,<4" "aiohttp-socks>=0.9,<1"
COPY apps/cloudflare/src/tor_research_collector.py /app/tor_research_collector.py
COPY apps/cloudflare/src/tor_socks_transport.py /app/tor_socks_transport.py
COPY apps/cloudflare/src/onion_address.py /app/onion_address.py
COPY research-onion-collector/collector.py /app/collector.py
USER 10001:10001
ENTRYPOINT ["python", "/app/collector.py"]
