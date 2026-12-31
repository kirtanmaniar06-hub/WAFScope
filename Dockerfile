FROM python:3.12-slim-trixie
RUN apt-get update && apt-get install -y --no-install-recommends \
    nginx libnginx-mod-http-modsecurity modsecurity-crs \
    && rm -rf /var/lib/apt/lists/* \
    && mkdir /evidence && chown 10001:10001 /evidence
COPY firewall.py shop.py smoke.py /opt/lab/
USER 10001:10001
WORKDIR /evidence
