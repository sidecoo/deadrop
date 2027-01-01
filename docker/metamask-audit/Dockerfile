FROM node:24-bookworm-slim

ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update \
 && apt-get install -y --no-install-recommends \
      chromium \
      xvfb \
      xauth \
      dbus-x11 \
      fonts-liberation \
      ca-certificates \
      curl \
      iproute2 \
      dnsutils \
      python3 \
      procps \
 && rm -rf /var/lib/apt/lists/*

WORKDIR /opt/metamask-audit
RUN npm init -y >/dev/null 2>&1 \
 && npm install --omit=dev playwright-core@1.52.0 viem@2.45.3

COPY docker/metamask-audit/dapp-server.mjs /opt/metamask-audit/dapp-server.mjs
COPY docker/metamask-audit/drive-metamask.mjs /opt/metamask-audit/drive-metamask.mjs
COPY docker/metamask-audit/parse-pcap.py /opt/metamask-audit/parse-pcap.py

ENV PLAYWRIGHT_CHROMIUM_EXECUTABLE_PATH=/usr/bin/chromium
ENV DISPLAY=:99

CMD ["sleep", "infinity"]
