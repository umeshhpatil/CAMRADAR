FROM python:3.12-slim
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY camradar_server ./camradar_server
ENV CAMRADAR_DB=/data/camradar.db
VOLUME /data
EXPOSE 8000
CMD ["uvicorn", "camradar_server.app:_app_from_env", "--factory", "--host", "0.0.0.0", "--port", "8000"]
