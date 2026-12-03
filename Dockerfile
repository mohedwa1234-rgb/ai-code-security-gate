# AI Code Security Gate — للنشر على Northflank (وأي منصة تدعم Docker)
FROM python:3.12-slim
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY gate ./gate
COPY policy.yaml .
EXPOSE 8000
CMD ["sh", "-c", "uvicorn gate.api:app --host 0.0.0.0 --port ${PORT:-8000}"]
