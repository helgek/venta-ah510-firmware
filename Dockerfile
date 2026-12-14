# Ubuntu 24.04 + Ghidra 11.3.1 + Java 21 + ESP32/Xtensa + OpenAI agent
FROM ubuntu:24.04

ENV DEBIAN_FRONTEND=noninteractive \
    JAVA_HOME=/usr/lib/jvm/java-21-openjdk-amd64 \
    GHIDRA_INSTALL_DIR=/opt/ghidra \
    PATH=/opt/venv/bin:/opt/ghidra/support:$PATH \
    PYTHONUNBUFFERED=1

RUN apt-get update && apt-get install -y --no-install-recommends \
      ca-certificates curl unzip python3 python3-venv python3-pip \
      openjdk-21-jdk-headless git binutils file \
      libxrender1 libxtst6 libxi6 libxext6 libfreetype6 \
    && rm -rf /var/lib/apt/lists/*

# Official Ghidra 11.3.1 release. Verify checksum before extraction.
ARG GHIDRA_VERSION=11.3.1
ARG GHIDRA_ARCHIVE=ghidra_11.3.1_PUBLIC_20250219.zip
ARG GHIDRA_SHA256=bcda0a9de8993444766cc255964c65c042b291ddaf6c50d654e316e442b441fa
RUN curl -fsSL "https://github.com/NationalSecurityAgency/ghidra/releases/download/Ghidra_11.3.1_build/${GHIDRA_ARCHIVE}" -o /tmp/ghidra.zip \
    && echo "${GHIDRA_SHA256}  /tmp/ghidra.zip" | sha256sum -c - \
    && unzip -q /tmp/ghidra.zip -d /opt \
    && mv /opt/ghidra_11.3.1_PUBLIC /opt/ghidra \
    && rm -f /tmp/ghidra.zip

RUN python3 -m venv /opt/venv \
    && /opt/venv/bin/pip install --no-cache-dir --upgrade pip setuptools wheel \
    && /opt/venv/bin/pip install --no-cache-dir \
       pyghidra pyghidra-mcp esptool \
    && /opt/venv/bin/pip install --no-cache-dir -r /dev/null

COPY requirements-agent.txt /tmp/requirements-agent.txt
RUN /opt/venv/bin/pip install --no-cache-dir -r /tmp/requirements-agent.txt \
    && rm -f /tmp/requirements-agent.txt

WORKDIR /workspace
CMD ["/bin/bash"]
