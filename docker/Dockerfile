FROM php:8.5-fpm-alpine

RUN apk add --no-cache --upgrade 'libxml2>=2.13.9-r5' 'busybox>=1.38.0-r13' 'busybox-binsh>=1.38.0-r13' 'ssl_client>=1.38.0-r13' nginx supervisor curl oniguruma sqlite-libs libssh2 \
    && apk add --no-cache --virtual .build-deps $PHPIZE_DEPS build-base curl-dev libssh2-dev oniguruma-dev openssl-dev sqlite-dev zlib-dev \
    && curl --fail --silent --show-error --location https://curl.se/download/curl-8.23.0.tar.xz --output /tmp/curl.tar.xz \
    && echo '8dadd7d2536a314f982ad05a651b713f426bf7d02cc2c76cffb9796f2218e6c5  /tmp/curl.tar.xz' | sha256sum -c - \
    && mkdir /tmp/curl-src \
    && tar -xf /tmp/curl.tar.xz -C /tmp/curl-src --strip-components=1 \
    && cd /tmp/curl-src \
    && ./configure --prefix=/usr/local --with-openssl --with-libssh2 --disable-static --enable-shared \
    && make -j"$(nproc)" \
    && make install \
    && PATH="/usr/local/bin:$PATH" docker-php-ext-install -j"$(nproc)" curl mbstring pdo_sqlite \
    && apk del .build-deps \
    && rm -rf /tmp/curl-src /tmp/curl.tar.xz \
    && sed -i 's/^;clear_env = no/clear_env = no/' /usr/local/etc/php-fpm.d/www.conf \
    && mkdir -p /run/nginx /var/lib/infrawatchtower \
    && chown -R www-data:www-data /var/lib/infrawatchtower

WORKDIR /var/www/html
COPY index.html ./
COPY assets/ ./assets/
COPY server/ ./server/
COPY docker/nginx.conf /etc/nginx/http.d/default.conf
COPY docker/supervisord.conf /etc/supervisord.conf
COPY docker/import-loop.sh /usr/local/bin/import-loop
RUN chmod 755 /usr/local/bin/import-loop

ENV MONITOR_DB=/var/lib/infrawatchtower/monitor.db
EXPOSE 80

CMD ["supervisord", "-c", "/etc/supervisord.conf"]
