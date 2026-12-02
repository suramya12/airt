# AIRT sealed runner image. Build it with setup.ps1 -Runner (setup.sh --runner) or
#   python -m airt.runner build [--with-tools]
# The base image is the only thing the build pulls. Pin it by digest once you have checked it:
#   --build-arg PYTHON_BASE=python:3.12-slim@sha256:<digest of the python:3.12-slim you trust>
# WITH_TOOLS=1 also installs the pinned pip tools and downloads the Linux toolbelt binaries from their official
# GitHub releases, each verified against the release's published SHA-256 checksums (runner/fetch_tools.py).
ARG PYTHON_BASE=python:3.12-slim
FROM ${PYTHON_BASE}

ARG WITH_TOOLS=0
ARG PIP_PINS=""

RUN groupadd --gid 1000 airt && useradd --uid 1000 --gid 1000 --no-create-home --shell /usr/sbin/nologin airt \
 && mkdir -p /opt/airt/tools /work && chown 1000:1000 /work
COPY relay.py probe.py fetch_tools.py /opt/airt/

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
