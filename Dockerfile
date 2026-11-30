FROM python:3.12-slim
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY . .
RUN mkdir -p /data && chmod 777 /data
ENV DATA_DIR=/data PORT=7860
CMD gunicorn app:app -b 0.0.0.0:${PORT} --workers 1 --threads 8 --timeout 600
