# Trishula Secret Sentinel - Sovereign Container Image
FROM python:3.12-slim-bookworm

LABEL org.opencontainers.image.title="Trishula Secret Sentinel" \
      org.opencontainers.image.description="Air-gapped secret scanner. 34 patterns, entropy analysis, SHA3-512 Merkle attestation. Zero dependencies." \
      org.opencontainers.image.url="https://trishulasoftware.github.io" \
      org.opencontainers.image.source="https://github.com/TrishulaSoftware/trishula-secret-sentinel" \
      org.opencontainers.image.vendor="Trishula Software" \
      org.opencontainers.image.authors="Cliff Finneyfrock" \
      org.opencontainers.image.licenses="MIT"

WORKDIR /app

RUN groupadd -r sentinel && useradd -r -g sentinel sentinel

COPY secret_sentinel.py mcp_server.py pyproject.toml README.md LICENSE SKILL.md ./

RUN python -m py_compile secret_sentinel.py mcp_server.py && \
    pip install --no-cache-dir . && \
    chown -R sentinel:sentinel /app

USER sentinel

ENTRYPOINT ["secret-sentinel"]
CMD ["--help"]
