# Planted: an old nginx (1.18.0, in AIRT's known-vulnerable list), TLS 1.0 and 1.1 with weak ciphers, a 1024-bit
# self-signed certificate whose names give away the staging host, and no hardening headers.
FROM nginx:1.18.0
RUN sed -i 's/^MinProtocol.*/MinProtocol = TLSv1/; s/^CipherString.*/CipherString = ALL:@SECLEVEL=0/' /etc/ssl/openssl.cnf \
 && mkdir -p /etc/nginx/tls \
 && openssl req -x509 -newkey rsa:1024 -sha1 -nodes -days 3650 -subj "/CN=www.lab.test/O=AIRT lab" \
      -addext "subjectAltName=DNS:www.lab.test,DNS:staging.lab.test" \
      -keyout /etc/nginx/tls/lab.key -out /etc/nginx/tls/lab.crt
COPY nginx.conf /etc/nginx/nginx.conf
COPY staging/ /srv/staging/
