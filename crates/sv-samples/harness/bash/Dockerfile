FROM ubuntu:24.04@sha256:541f4bc68ba6724c7bbf055e3f8e9fd1be134f690a5521a22e7904249ed82f09
RUN apt-get update && apt-get install -y --no-install-recommends \
    bzip2 ca-certificates curl jq mysql-client-8.0 openssh-client postgresql-client-16 shellcheck unzip \
 && rm -rf /var/lib/apt/lists/*
# awscli and go-sqlcmd
RUN curl -fsSL "https://awscli.amazonaws.com/awscli-exe-linux-$(uname -m)-2.44.8.zip" -o /tmp/aws.zip \
 && unzip -q /tmp/aws.zip -d /tmp && /tmp/aws/install && rm -rf /tmp/aws* \
 && curl -fsSL "https://github.com/microsoft/go-sqlcmd/releases/download/v1.11.0/sqlcmd-linux-$(dpkg --print-architecture).tar.bz2" \
    | tar -xj -C /usr/local/bin sqlcmd
COPY build case /harness/
