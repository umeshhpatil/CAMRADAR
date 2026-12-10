FROM python:3.12-slim
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY camradar_server ./camradar_server
ENV CAMRADAR_DB=/data/camradar.db PYTHONUNBUFFERED=1
RUN mkdir -p /data
EXPOSE 8000
# Hosting platforms (Render, Railway, Fly) pass the port in $PORT.
CMD ["sh", "-c", "exec uvicorn camradar_server.app:_app_from_env --factory --host 0.0.0.0 --port ${PORT:-8000} --proxy-headers --forwarded-allow-ips='*'"]
