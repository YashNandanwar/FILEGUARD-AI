FROM python:3.12-slim

# Install system dependencies for YARA and ClamAV client
RUN apt-get update && apt-get install -y --no-install-recommends \
    build-essential \
    clamav-daemon \
    libclamav-dev \
    libmagic1 \
    curl \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

# Copy requirements and install
COPY backend/requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Copy backend source and YARA rules
COPY backend /app/backend
COPY yara-rules /app/yara-rules

WORKDIR /app/backend

ENV PYTHONPATH=/app/backend \
    YARA_RULES_DIR=/app/yara-rules \
    UPLOAD_DIR=/tmp/fileguard_uploads

EXPOSE 8000

CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]
