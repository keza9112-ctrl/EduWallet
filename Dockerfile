FROM python:3.12-slim

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PIP_NO_CACHE_DIR=1 \
    PORT=8080

WORKDIR /app

COPY requirements.txt .
RUN pip install -r requirements.txt

COPY . .

# Run as a non-root user. /app/static/uploads is writable but NOT persistent:
# use Cloudinary for photos (CLOUDINARY_* secrets) and Postgres (DATABASE_URL) for data.
RUN useradd --create-home app && chown -R app:app /app
USER app

EXPOSE 8080

# One worker + threads: the app creates its tables on start-up, so a single
# process avoids start-up races. Raise --threads for more concurrency.
CMD ["gunicorn", "wsgi:app", \
     "--bind", "0.0.0.0:8080", \
     "--workers", "1", "--threads", "8", \
     "--timeout", "60", \
     "--forwarded-allow-ips", "*", \
     "--access-logfile", "-"]
