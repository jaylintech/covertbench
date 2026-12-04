FROM zeek/zeek:lts

RUN apt-get update && apt-get install -y --no-install-recommends git ca-certificates tcpdump \
    && rm -rf /var/lib/apt/lists/* \
    && zkg autoconfig --force \
    && zkg install --force zeek/foxio/ja4-zeek-scripts
