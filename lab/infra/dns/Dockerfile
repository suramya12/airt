FROM coredns/coredns:1.11.1@sha256:1eeb4c7316bacb1d4c8ead65571cd92dd21e27359f0d4917f1a5822a73b75db1
COPY Corefile /Corefile
COPY lab.test.zone /zones/lab.test.zone
EXPOSE 53/udp 53/tcp
CMD ["-conf", "/Corefile"]
