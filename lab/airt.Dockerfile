# AIRT inside the lab network, for the live tests against the lab. Build context: the kit root.
FROM docker:29-cli AS dockercli
FROM python:3.12-slim
COPY --from=dockercli /usr/local/bin/docker /usr/local/bin/docker
COPY requirements.lock /tmp/requirements.lock
COPY requirements-dev.txt /tmp/requirements-dev.txt
RUN pip install --no-cache-dir -r /tmp/requirements.lock -r /tmp/requirements-dev.txt
COPY . /airt
# The gated tool containers join the lab network; network tools never run in this container itself.
RUN printf 'runner:\n  mode: docker\n  gate_network: airt-lab\n' > /airt/config.yaml
ENV AIRT_KIT_ROOT=/airt AIRT_PROJECTS_DIR=/airt/lab/projects PYTHONPATH=/airt PYTHONIOENCODING=utf-8 \
    PYTHONDONTWRITEBYTECODE=1 AIRT_LAB=1
WORKDIR /airt
