# WAFScope | Lab image | Install NGINX, ModSecurity and CRS and copy the shop and tests.
FROM python:3.12-slim-trixie
RUN apt-get update && apt-get install -y --no-install-recommends \
    nginx libnginx-mod-http-modsecurity modsecurity-crs \
    && rm -rf /var/lib/apt/lists/* \
    && mkdir /evidence && chown 10001:10001 /evidence
COPY firewall.py shop.py /opt/lab/
COPY tests/ /opt/lab/tests/
USER 10001:10001
WORKDIR /evidence
