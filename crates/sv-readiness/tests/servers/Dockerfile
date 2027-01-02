# Real servers for tests/containers.rs. Nothing is set up here: the tests write the settings.
FROM alpine:latest
RUN apk add --no-cache samba-dc krb5 openssl chrony rsyslog rsyslog-tls openssh-server
CMD ["sleep", "3600"]
