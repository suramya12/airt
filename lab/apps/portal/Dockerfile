# Lab target `portal` (PHP on Apache, SQLite). Planted in the document root: source-control metadata and a
# database backup that anyone can download.
FROM php:8.3-apache@sha256:28e8ffe3a7265b554113c252d42f1367edcc7f2d4d925f87c31b8529e1e58fcd
COPY src/ /var/www/html/
RUN mkdir /var/www/html/.git \
 && printf 'ref: refs/heads/main\n' > /var/www/html/.git/HEAD \
 && printf '[core]\n\trepositoryformatversion = 0\n\tbare = false\n[remote "origin"]\n\turl = https://git.lab.test/portal.git\n' > /var/www/html/.git/config \
 && printf -- '-- portal backup, synthetic\nCREATE TABLE staff (id INTEGER PRIMARY KEY, name TEXT, title TEXT, phone TEXT);\nINSERT INTO staff VALUES (1, %s, %s, %s);\n' "'Ada Example'" "'Director'" "'555-0100'" > /var/www/html/backup.sql \
 && echo 'ServerName portal.lab.test' > /etc/apache2/conf-enabled/servername.conf
EXPOSE 80
