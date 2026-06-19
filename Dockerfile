# Custom Apache httpd image with mod_auth_gssapi installed.
# Stock Apache images do NOT ship this module - it must be built/installed.
#
# Build:
#   docker build -t your-registry/apache-gssapi:latest .
#   docker push your-registry/apache-gssapi:latest
#
# Then set this image on the "gssapi-sidecar" container in
# manifests/sample-app-spnego.yaml instead of bitnami/apache:latest.

FROM debian:12-slim

RUN apt-get update && \
    apt-get install -y --no-install-recommends \
        apache2 \
        libapache2-mod-auth-gssapi \
        krb5-user \
        ca-certificates && \
    rm -rf /var/lib/apt/lists/*

RUN a2enmod auth_gssapi proxy proxy_http headers && \
    a2dissite 000-default

COPY krb5.conf /etc/krb5.conf

EXPOSE 80

CMD ["apache2ctl", "-D", "FOREGROUND"]
