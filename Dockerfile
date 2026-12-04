# Stage 1: Build React/Tailwind frontend
FROM node:22-alpine AS frontend-build
WORKDIR /app/frontend
COPY frontend/package*.json ./
RUN npm ci
COPY frontend/ ./
RUN npm run build

# Stage 2: Python/Django + tcpdump/tshark runtime
FROM python:3.13-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    TIMETRAVEL_PORT=8000 \
    TIMETRAVEL_DATA_DIR=/data \
    TIMETRAVEL_SECRETS_DIR=/data/.secrets

RUN apt-get update && apt-get install -y --no-install-recommends \
    tcpdump \
    tshark \
    libcap2-bin \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt

COPY manage.py ./
COPY backend/ ./backend/
COPY api/ ./api/
COPY --from=frontend-build /app/frontend/dist ./frontend/dist

RUN mkdir -p /data/.secrets && python manage.py collectstatic --noinput

EXPOSE 8000

CMD ["sh", "-c", "python manage.py makemigrations api --noinput && python manage.py migrate --noinput && exec gunicorn backend.wsgi:application --bind 0.0.0.0:${TIMETRAVEL_PORT:-8000} --workers 2 --threads 4 --timeout 120"]
