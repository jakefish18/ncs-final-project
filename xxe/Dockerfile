FROM php:7.4-apache

# Debian bullseye moved to archive; point apt at archive.debian.org so the build works
RUN sed -i 's|deb.debian.org|archive.debian.org|g' /etc/apt/sources.list \
    && sed -i '/debian-security/d' /etc/apt/sources.list \
    && apt-get update \
    && apt-get install --no-install-recommends -y libxml2-dev \
    && docker-php-ext-install dom \
    && apt-get clean

COPY . /var/www/html/

RUN chown -R www-data:www-data /var/www/html

EXPOSE 80

USER www-data

HEALTHCHECK --interval=30s --timeout=10s --retries=3 \
  CMD curl --fail http://localhost/ || exit 1

CMD ["apache2-foreground"]
