FROM python:3.13-slim
ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1 HOME=/home/tbank
WORKDIR /app
COPY pyproject.toml README.md LICENSE ./
COPY tbank_mcp ./tbank_mcp
RUN pip install --no-cache-dir . && useradd --create-home --uid 10001 tbank
USER tbank
ENTRYPOINT ["tbank-mcp"]
