FROM coredns/coredns:1.11.1
COPY Corefile /Corefile
COPY lab.test.zone /zones/lab.test.zone
EXPOSE 53/udp 53/tcp
CMD ["-conf", "/Corefile"]
