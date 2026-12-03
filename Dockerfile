# WAM backend container.
# Built from the repo root:  docker build -t wam-backend .
FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /app

# Install dependencies first for better layer caching.
COPY requirements.txt requirements-docker.txt ./
RUN pip install --no-cache-dir -r requirements-docker.txt

# Application code.
COPY backend/ ./backend/

# The app factory (create_app) and all imports live in backend/.
WORKDIR /app/backend

EXPOSE 5000

# Single worker + threads so the in-process AI daily budget / cache stay shared.
# Scale workers up only if you don't rely on the exact AI_DAILY_LIMIT.
CMD ["gunicorn", "--bind", "0.0.0.0:5000", \
     "--workers", "1", "--threads", "4", "--timeout", "30", \
     "app:create_app()"]
