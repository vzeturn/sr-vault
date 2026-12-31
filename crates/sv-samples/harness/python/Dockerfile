FROM python:3.14-slim-trixie@sha256:6d1ef73b35eb9aa9e2e268517bc82e2e8ec7a74dbac397b46c70b020331084d0
ADD https://packages.microsoft.com/config/debian/13/packages-microsoft-prod.deb /tmp/
RUN dpkg -i /tmp/packages-microsoft-prod.deb && apt-get update \
 && ACCEPT_EULA=Y apt-get install -y --no-install-recommends curl unixodbc msodbcsql18=18.7.2.1-1 \
 && rm -rf /var/lib/apt/lists/*
COPY requirements.txt /tmp/
RUN pip install --no-cache-dir -r /tmp/requirements.txt
COPY case /harness/
