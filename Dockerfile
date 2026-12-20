FROM python:3.12-slim
WORKDIR /app
RUN useradd --create-home --shell /bin/bash socuser
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY rules/ ./rules/
COPY src/ ./src/
RUN mkdir -p /app/logs /app/reports && chown -R socuser:socuser /app
USER socuser
ENV PYTHONUNBUFFERED=1
CMD ["python", "-m", "src.main"]
