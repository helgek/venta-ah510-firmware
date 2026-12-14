# Ubuntu 24.04 + Ghidra 12.1.2 + Java 21 + ESP32/Xtensa + OpenAI agent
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

# Official Ghidra 12.1.2 release. Verify checksum before extraction.
ARG GHIDRA_ARCHIVE=ghidra_12.1.2_PUBLIC_20260605.zip
ARG GHIDRA_SHA256=b62e81a0390618466c019c60d8c2f796ced2509c4c1aea4a37644a77272cf99d
RUN curl -fsSL "https://github.com/NationalSecurityAgency/ghidra/releases/download/Ghidra_12.1.2_build/${GHIDRA_ARCHIVE}" -o /tmp/ghidra.zip \
    && echo "${GHIDRA_SHA256}  /tmp/ghidra.zip" | sha256sum -c - \
    && unzip -q /tmp/ghidra.zip -d /opt \
    && mv /opt/ghidra_12.1.2_PUBLIC /opt/ghidra \
    && rm -f /tmp/ghidra.zip

RUN python3 -m venv /opt/venv \
    && /opt/venv/bin/pip install --no-cache-dir --upgrade pip setuptools wheel \
    && /opt/venv/bin/pip install --no-cache-dir \
       pyghidra==3.2.0 pyghidra-mcp==0.3.0 esptool==5.7.0 mcp==2.3.0

COPY requirements-agent.txt /tmp/requirements-agent.txt
RUN /opt/venv/bin/pip install --no-cache-dir -r /tmp/requirements-agent.txt \
    && rm -f /tmp/requirements-agent.txt

WORKDIR /workspace
CMD ["/bin/bash"]
