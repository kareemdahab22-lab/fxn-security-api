# Use Python 3.12 slim image as base
FROM python:3.12-slim

# Set working directory
WORKDIR /app

# Install system dependencies including Docker CLI and Nmap
RUN apt-get update && apt-get install -y --no-install-recommends \
    curl \
    ca-certificates \
    gnupg \
    lsb-release \
    nmap \
    && curl -fsSL https://download.docker.com/linux/debian/gpg | gpg --dearmor -o /usr/share/keyrings/docker-archive-keyring.gpg \
    && echo "deb [arch=$(dpkg --print-architecture) signed-by=/usr/share/keyrings/docker-archive-keyring.gpg] https://download.docker.com/linux/debian $(lsb_release -cs) stable" | tee /etc/apt/sources.list.d/docker.list > /dev/null \
    && apt-get update \
    && apt-get install -y docker-ce-cli \
    && rm -rf /var/lib/apt/lists/*

# Copy requirements file
COPY requirements.txt requirements.txt

# Install Python dependencies
RUN pip install --no-cache-dir -r requirements.txt

# Create necessary directories
RUN mkdir -p logs reports patches

# Install security tool binaries
# Tools run via sibling containers (Docker-out-of-Docker)
# Environment variables for reference
ENV NUCLEI_VERSION=3.2.7 FFUF_VERSION=2.1.0 DALFOX_VERSION=2.9.1 TRIVY_VERSION=0.52.2

# DEEP FIX: Install Nuclei binary directly and pre-download templates
COPY --from=projectdiscovery/nuclei:latest /usr/local/bin/nuclei /usr/local/bin/nuclei
RUN chmod +x /usr/local/bin/nuclei && \
    nuclei -update-templates -silent && \
    echo "Templates downloaded: $(nuclei -tl -silent 2>/dev/null | wc -l)" && \
    nuclei -version

# Copy application code
COPY . .

# Expose port
EXPOSE 8000

# Health check
HEALTHCHECK --interval=30s --timeout=10s --start-period=40s --retries=3 \
    CMD curl -f http://localhost:8000/health || exit 1

# Run the application
CMD ["uvicorn", "security_api_main:app", "--host", "0.0.0.0", "--port", "8000"]
