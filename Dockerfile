# rsa-2048-audit in a container: docker run --rm -v "$PWD:/src" rsa-2048-audit scan /src
FROM python:3.12-slim
RUN apt-get update \
 && apt-get install -y --no-install-recommends openssl git openssh-client ca-certificates \
 && rm -rf /var/lib/apt/lists/*
COPY pyproject.toml README.md LICENSE /opt/rsa-2048-audit/
COPY rsa2048_audit /opt/rsa-2048-audit/rsa2048_audit
RUN pip install --no-cache-dir /opt/rsa-2048-audit \
 && git config --system --add safe.directory '*'
# Reports go to /src/rsa-2048-audit-report unless --out says otherwise. Run as your own user to keep file ownership:
#   docker run --rm -u "$(id -u):$(id -g)" -v "$PWD:/src" rsa-2048-audit scan /src --out /src/rsa-2048-audit-report
WORKDIR /src
ENTRYPOINT ["rsa-2048-audit"]
CMD ["--help"]
