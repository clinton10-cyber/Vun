FROM projectdiscovery/nuclei:v3.11.1 AS nuclei

FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    HOME=/home/app \
    PORT=8000

WORKDIR /app

RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --create-home --uid 10001 app

COPY --from=nuclei /usr/local/bin/nuclei /usr/local/bin/nuclei

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY app ./app

RUN chown -R app:app /app /home/app
USER app

# Download templates at build time so the first Safe or Active scan does
# not spend minutes downloading them or fail on a read-only home folder.
RUN nuclei -update-templates -duc

EXPOSE 8000

# Render injects PORT. Binding a fixed port is a common reason a Docker
# web service fails its health check on Render.
CMD ["sh", "-c", "uvicorn app.main:app --host 0.0.0.0 --port ${PORT:-8000}"]
