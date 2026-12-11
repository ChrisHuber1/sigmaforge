# SigmaForge — Sigma -> SIEM query converter
FROM python:3.13-slim

# No .pyc, unbuffered logs
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PORT=8807

WORKDIR /app

# Install deps first for layer caching
# requirements.lock pins every package (including transitive ones) by hash.
COPY requirements.lock .
RUN pip install --no-cache-dir --require-hashes -r requirements.lock

# App code
COPY backend/ ./backend/
COPY frontend/ ./frontend/
COPY samples/ ./samples/

# Run as an unprivileged user
RUN useradd --create-home --uid 10001 sigmaforge
USER sigmaforge

EXPOSE 8807

# For public exposure set at least:
#   -e SIGMAFORGE_ALLOWED_HOSTS=sigma.example.com   (the app only answers for
#      localhost / 127.0.0.1 unless told which hostnames it is served under)
#   -e SIGMAFORGE_CORS_ORIGINS=https://sigma.example.com
#   -e SIGMAFORGE_TRUST_PROXY=1   (if behind a reverse proxy)
# and terminate TLS + apply request timeouts at the proxy.
HEALTHCHECK --interval=30s --timeout=3s --retries=3 \
    CMD python -c "import urllib.request,sys; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8807/api/health').status==200 else 1)"

CMD ["python", "-m", "uvicorn", "backend.main:app", "--host", "0.0.0.0", "--port", "8807"]
