FROM eclipse-temurin:11-jre-jammy

# Install ZAP with retry logic
ENV ZAP_VERSION=2.14.0
ENV ZAP_URL=https://github.com/zaproxy/zaproxy/releases/download/v${ZAP_VERSION}/ZAP_${ZAP_VERSION}.zip

# Install required packages and download ZAP with retry logic
RUN apt-get update && \
    apt-get install -y --no-install-recommends \
    wget \
    unzip \
    && echo "Downloading ZAP..." \
    && for i in {1..5}; do \
         wget -q --show-progress --progress=bar:force:noscroll -O /tmp/zap.zip "$ZAP_URL" && break || \
         echo "Download attempt $i/5 failed, retrying in 5 seconds..." && sleep 5; \
       done \
    && echo "Extracting ZAP..." \
    && unzip -q /tmp/zap.zip -d /opt \
    && mv "/opt/ZAP_${ZAP_VERSION}" /opt/zaproxy \
    && rm -f /tmp/zap.zip \
    && apt-get remove -y wget unzip \
    && apt-get autoremove -y \
    && apt-get clean \
    && rm -rf /var/lib/apt/lists/*

# Create a non-root user
RUN groupadd -r zap && useradd -r -g zap -d /zap zap
RUN mkdir -p /zap/wrk && \
    chown -R zap:zap /zap && \
    chown -R zap:zap /opt/zaproxy

# Switch to non-root user
USER zap
WORKDIR /zap

# Set up the entry point
COPY --chown=zap:zap zap-baseline.py /zap/
RUN chmod +x /zap/zap-baseline.py

# Default port for ZAP
EXPOSE 8080 8090

# Default command to run ZAP
ENTRYPOINT ["/opt/zaproxy/zap.sh", "-daemon", "-host", "0.0.0.0", "-port", "8080", "-config", "api.disablekey=true", "-config", "api.addrs.addr.name=.*", "-config", "api.addrs.addr.regex=true"]
