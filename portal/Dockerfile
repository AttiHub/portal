FROM python:3.11-slim-bookworm

RUN apt-get update && apt-get install -y --no-install-recommends \
    libpq-dev gcc libldap2-dev libsasl2-dev libxml2-dev libxslt1-dev \
    wkhtmltopdf libmagic1 \
    && rm -rf /var/lib/apt/lists/*

RUN useradd -m -r -s /bin/bash meridian

WORKDIR /opt/meridian

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt gunicorn

COPY . .

RUN mkdir -p /opt/meridian/docstore /var/log/meridian /tmp/meridian_conv \
    && chown -R meridian:meridian /opt/meridian /var/log/meridian /tmp/meridian_conv

USER meridian

EXPOSE 5000

HEALTHCHECK --interval=30s --timeout=5s --retries=3 \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://localhost:5000/login')"

CMD ["gunicorn", "--bind", "0.0.0.0:5000", "--workers", "4", "--timeout", "120", "wsgi:application"]
