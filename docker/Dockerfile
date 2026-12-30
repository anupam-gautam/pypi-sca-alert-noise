FROM python:3.12-slim

ARG OSV_SCANNER_VERSION=2.8.1
ARG TRIVY_VERSION=0.77.0

RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates \
    curl \
    git \
    jq \
    && rm -rf /var/lib/apt/lists/*

# Install OSV-Scanner
RUN curl -fsSL -o /usr/local/bin/osv-scanner \
    "https://github.com/google/osv-scanner/releases/download/v${OSV_SCANNER_VERSION}/osv-scanner_linux_amd64" \
    && chmod +x /usr/local/bin/osv-scanner

# Install Trivy
RUN curl -fsSL -o /tmp/trivy.deb \
    "https://github.com/aquasecurity/trivy/releases/download/v${TRIVY_VERSION}/trivy_${TRIVY_VERSION}_Linux-64bit.deb" \
    && dpkg -i /tmp/trivy.deb \
    && rm -f /tmp/trivy.deb

# Create non-root user for isolated execution
RUN useradd --create-home --shell /bin/bash scanner
USER scanner
WORKDIR /workspace

CMD ["bash"]
