FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONPATH=/app \
    PIP_NO_CACHE_DIR=1

WORKDIR /app

COPY requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt

COPY . .

# Ports are also declared in docker-compose.yml; these are useful for `docker run`.
EXPOSE 8080 8081 8082 5353/udp

CMD ["python", "-u", "-m", "admin_web.app"]
