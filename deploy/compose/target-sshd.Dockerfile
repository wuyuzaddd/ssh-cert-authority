# syntax=docker/dockerfile:1

# Development-only Linux Target sshd image for the compose integration stack.
# It trusts only the CA user-certificate public key published by ca-bootstrap.
FROM alpine:3.20
RUN apk add --no-cache openssh-server openssh-keygen \
 && adduser -D -s /bin/sh smoke \
 && passwd -d smoke \
 && mkdir -p /run/sshd /trust /home/smoke/.ssh \
 && chmod 700 /home/smoke/.ssh \
 && chown -R smoke:smoke /home/smoke
COPY deploy/compose/target-sshd/sshd_config /etc/ssh/sshd_config
COPY deploy/compose/target-sshd/entrypoint.sh /usr/local/bin/target-sshd-entrypoint.sh
RUN chmod 0755 /usr/local/bin/target-sshd-entrypoint.sh
EXPOSE 22
ENTRYPOINT ["/usr/local/bin/target-sshd-entrypoint.sh"]
