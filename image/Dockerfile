FROM aquasec/trivy:0.77.0@sha256:6c905f47039ccead7e05e9c452b9a880e02d5a410d7eb6b70fa71fd9f7f54a36 AS trivy

FROM wazuh/wazuh-agent:5.0.0

# The Python metadata goes because the agent would report the packages in this
# image as Python packages installed on the NAS.
RUN dnf install -y --nodocs --setopt=install_weak_deps=0 python3 python3-websocket-client \
 && dnf clean all \
 && rm -rf /usr/lib*/python3*/site-packages/*-info
COPY --from=trivy /usr/local/bin/trivy /usr/local/bin/trivy

# The base image copies /wazuh-config-mount over /var/ossec, and runs
# /entrypoint-scripts/*.sh before the agent, on every start.
COPY ossec.conf /wazuh-config-mount/etc/ossec.conf
COPY start.sh /entrypoint-scripts/truenas.sh
COPY collector.py /truenas/collector.py
COPY wazuh /wazuh

# Wazuh's own responses would change this container instead of the NAS.
RUN rm /var/ossec/active-response/bin/*
COPY --chown=root:wazuh --chmod=750 disable-account.py /var/ossec/active-response/bin/disable-account

LABEL org.opencontainers.image.source=https://github.com/ANDI-neV/wazuh-truenas
# With `pid: host`, tini is not PID 1 and has to be told to reap orphans.
ENV TINI_SUBREAPER=1 \
    WAZUH_AGENT_NAME=truenas \
    TRUENAS_URL=wss://127.0.0.1/api/current \
    TRIVY_SEVERITY=HIGH,CRITICAL \
    TRIVY_IGNORE_UNFIXED=true
VOLUME /var/ossec/etc
