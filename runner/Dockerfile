# AIRT sealed runner image. Build it with setup.ps1 -Runner (setup.sh --runner) or
#   python -m airt.runner build [--with-tools]
# The build pulls the base image and, for the recon operations, five Debian packages from the base image's own
# release (RECON_PINS, from airt/catalog/recon.yaml). The base is pinned by digest (the multi-platform index of
# python:3.12-slim, looked up on 2026-12-04). To move it, change the digest here and rebuild; docs/TOOLS.md lists it.
# WITH_TOOLS=1 also installs the pinned pip tools and downloads the Linux toolbelt binaries from their official
# GitHub releases, each checked against the SHA-256 committed with its pin (runner/fetch_tools.py).
ARG PYTHON_BASE=python:3.12-slim@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016
FROM ${PYTHON_BASE}

ARG WITH_TOOLS=0
ARG PIP_PINS=""

RUN groupadd --gid 1000 airt && useradd --uid 1000 --gid 1000 --no-create-home --shell /usr/sbin/nologin airt \
 && mkdir -p /opt/airt/tools /work && chown 1000:1000 /work
COPY relay.py probe.py fetch_tools.py /opt/airt/
COPY netgate.py httpprobe.py /opt/airt/

# Recon tools of the gated container (nmap, sslscan, dig) and what its firewall needs (iptables, iproute2).
# RECON_PINS is a list of package=exact-version, APT_SNAPSHOT the day of the Debian archive they are taken from
# (snapshot.debian.org keeps every day, so the same versions and the same dependencies install next year too).
# apt checks the archive's signature; the build fails when a pinned version is not in that day's archive. The
# packages of the base image are brought to that day too, so a security fix arrives by moving the day forward.
ARG RECON_PINS=""
ARG APT_SNAPSHOT=""
RUN if [ -n "$RECON_PINS" ]; then \
      test -n "$APT_SNAPSHOT" || { echo "AIRT: RECON_PINS needs APT_SNAPSHOT" >&2; exit 1; } \
      && rm -f /etc/apt/sources.list.d/* \
      && for suite in "debian trixie" "debian trixie-updates" "debian-security trixie-security"; do \
           echo "deb [check-valid-until=no] http://snapshot.debian.org/archive/${suite% *}/$APT_SNAPSHOT ${suite#* } main"; \
         done > /etc/apt/sources.list \
      && apt-get update \
      && apt-get upgrade -y --no-install-recommends \
      && apt-get install -y --no-install-recommends $RECON_PINS \
      && rm -rf /var/lib/apt/lists/*; \
    fi

RUN if [ "$WITH_TOOLS" = "1" ]; then \
      pip install --no-cache-dir $PIP_PINS \
      && python /opt/airt/fetch_tools.py /opt/airt/tools \
      && for t in sqlmap arjun wafw00f; do \
           if command -v "$t" >/dev/null 2>&1; then ln -sf "$(command -v "$t")" "/opt/airt/tools/$t"; fi; \
         done; \
    fi

ENV PATH=/opt/airt/tools:$PATH \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1
USER 1000:1000
WORKDIR /work
CMD ["python", "/opt/airt/relay.py", "--help"]
