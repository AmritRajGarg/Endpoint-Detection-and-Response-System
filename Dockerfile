FROM python:3.13-slim
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt && mkdir /data && chown 10001 /data
COPY *.py dashboard.html ./
COPY rules/ ./rules/
USER 10001
ENV EDR_DB=/data/edr.db
CMD ["uvicorn","app:app","--host","0.0.0.0","--port","8000","--workers","1"]
