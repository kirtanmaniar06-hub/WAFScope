# WAFScope | Lab image | Install NGINX, ModSecurity and CRS and copy the shop and tests.
FROM python:3.12-slim-trixie@sha256:df5f432ededef71dda688441d1e57f631b2427541ac6cce5cf65da41745d3f76
RUN apt-get update && apt-get install -y --no-install-recommends \
    nginx libnginx-mod-http-modsecurity modsecurity-crs \
    && rm -rf /var/lib/apt/lists/* \
    && mkdir /evidence /history && chown 10001:10001 /evidence /history
COPY firewall.py shop.py /opt/lab/
COPY wafscope/ /opt/lab/wafscope/
COPY datasets/default.jsonl datasets/manifest.json /opt/lab/datasets/
COPY tools/__init__.py tools/build_datasets.py /opt/lab/tools/
COPY tests/ /opt/lab/tests/
USER 10001:10001
WORKDIR /evidence
