#!/bin/bash
# The host path of X is mounted at /host/X.
for path in etc usr/lib/os-release var/lib/dpkg; do
    [ -e "/host/$path" ] || echo "truenas: add the host path /$path to the app, with the mount path /host/$path"
done

# Show the agent the NAS's system version and packages instead of this image's.
ln -sfn /host/usr/lib/os-release /usr/lib/os-release
ln -sfn /host/var/lib/dpkg /var/lib/dpkg
rm -rf /var/lib/rpm

config=/var/ossec/etc/ossec.conf
id=$(grep -om1 'containers/[0-9a-f]\{64\}' /proc/self/mountinfo)
sed -i "s|CHANGE_CONTAINER_ID|${id#*/}|" "$config"
# TrueNAS's app form cannot give access to the NAS's processes, only YAML can.
if [ "$(cat /proc/1/comm)" = tini ]; then
    sed -i 's|<processes>yes|<processes>no|' "$config"
fi

while true; do
    python3 -u /truenas/collector.py
    sleep 30
done &
