FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

WORKDIR /app

RUN groupadd -g 10001 appuser && useradd -u 10001 -g 10001 -m appuser \
    && mkdir -p /var/lib/smb-soc/audit /var/lib/smb-soc/tenants \
    && chown -R 10001:10001 /app /var/lib/smb-soc

COPY --chown=10001:10001 pyproject.toml ./
COPY --chown=10001:10001 src ./src
COPY --chown=10001:10001 data/bank_csvs ./data/bank_csvs
COPY --chown=10001:10001 data/pos_exports ./data/pos_exports
COPY --chown=10001:10001 data/rag_docs ./data/rag_docs
COPY --chown=10001:10001 data/profiles ./data/profiles

USER 10001:10001
ENV PATH="/home/appuser/.local/bin:${PATH}"

RUN pip install --no-cache-dir --user . \
    && python -c "import ai_security_gate, smb_ai_soc; print('imports OK:', ai_security_gate.__version__)"

HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 \
    CMD python -c "import ai_security_gate, smb_ai_soc" || exit 1
