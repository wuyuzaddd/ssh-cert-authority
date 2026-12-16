#!/bin/sh
set -eu

mkdir -p /run/sshd
chmod 0755 /run/sshd

attempt=0
until [ -s /trust/ca.pub ]; do
  attempt=$((attempt + 1))
  if [ "$attempt" -ge 60 ]; then
    echo "target-sshd: CA public key was not published to /trust/ca.pub" >&2
    exit 1
  fi
  sleep 1
done

if ! ls /etc/ssh/ssh_host_*_key >/dev/null 2>&1; then
  ssh-keygen -A
fi

exec /usr/sbin/sshd -D -e -f /etc/ssh/sshd_config
