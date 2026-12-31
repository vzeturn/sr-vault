FROM composer:2@sha256:e9b7acaf51666397cca0df2e570b7e1bf01a3bb8154737244025b6e215baaa0e AS composer
FROM php:8.5-cli-trixie@sha256:50449b46baf90d8009a86cfd34d166d89c9a1b04cb44450f9e736dd9bde541bb
ADD https://packages.microsoft.com/config/debian/13/packages-microsoft-prod.deb /tmp/
RUN dpkg -i /tmp/packages-microsoft-prod.deb && apt-get update \
 && ACCEPT_EULA=Y apt-get install -y --no-install-recommends curl unzip libpq-dev unixodbc-dev msodbcsql18=18.7.2.1-1 \
 && docker-php-ext-configure pdo_odbc --with-pdo-odbc=unixODBC,/usr \
 && docker-php-ext-install pdo_pgsql pdo_mysql pdo_odbc \
 && pecl install pdo_sqlsrv-5.13.3 && docker-php-ext-enable pdo_sqlsrv \
 && rm -rf /var/lib/apt/lists/*
COPY --from=composer /usr/bin/composer /usr/bin/composer
WORKDIR /app
COPY composer.json ./
RUN composer install --no-interaction --no-progress
COPY case /harness/
