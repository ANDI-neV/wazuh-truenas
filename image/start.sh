#!/bin/bash
# The agent takes this container's own package database for the host's. The
# host's packages are the ones mounted at /var/lib/dpkg.
rm -rf /var/lib/rpm

while true; do
    python3 -u /truenas/collector.py
    sleep 30
done &
