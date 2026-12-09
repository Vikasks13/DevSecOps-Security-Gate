FROM python:3.12-slim

WORKDIR /workspace

COPY requirements-dev.txt requirements.txt ./
RUN pip install --no-cache-dir --upgrade pip \
    && pip install --no-cache-dir -r requirements-dev.txt

COPY app/ ./app/
COPY scripts/ ./scripts/
COPY tests/ ./tests/

ENTRYPOINT ["python", "scripts/security_gate.py"]
CMD ["--help"]
