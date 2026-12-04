# AIRT inside the lab network. Build context: the kit root. Two targets:
#   scripted   the live tests against the lab (tests/test_lab_live.py), no model
#   model      a model-driven run: the analyst's Claude Code reaches this container with `docker exec`
FROM docker:29-cli@sha256:4e60c31615e83523afbb59773b25d055c0da9edcd5f80a4c6a6eebad49de1a25 AS dockercli

FROM python:3.12-slim@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016 AS scripted
COPY --from=dockercli /usr/local/bin/docker /usr/local/bin/docker
COPY requirements.lock /tmp/requirements.lock
COPY requirements-dev.txt /tmp/requirements-dev.txt
RUN pip install --no-cache-dir --require-hashes -r /tmp/requirements.lock \
    && pip install --no-cache-dir -r /tmp/requirements-dev.txt
COPY . /airt
# The gated tool containers join the lab network; network tools never run in this container itself.
RUN printf 'runner:\n  mode: docker\n  gate_network: airt-lab\n' > /airt/config.yaml
ENV AIRT_KIT_ROOT=/airt AIRT_PROJECTS_DIR=/airt/lab/projects PYTHONPATH=/airt PYTHONIOENCODING=utf-8 \
    PYTHONDONTWRITEBYTECODE=1 AIRT_LAB=1
WORKDIR /airt

# The same AIRT for a model. Two differences. It has a window toolkit and Chromium: the approval popup is AIRT's own
# window, shown on the analyst's desktop through the display socket that docker-compose.yml mounts, and evidence
# figures are drawn with the browser. And it holds
# none of the files that name the planted issues: the lab's sources, the ground truth, the tests, the benchmark
# notes, and the comments in the manifests. What is left of lab/ is the project folder and the synthetic users.
FROM scripted AS model
RUN apt-get update && apt-get install -y --no-install-recommends tk \
      libnss3 libnspr4 libatk1.0-0 libatk-bridge2.0-0 libcups2 libdrm2 libxkbcommon0 libxcomposite1 libxdamage1 \
      libxfixes3 libxrandr2 libgbm1 libasound2 libpango-1.0-0 libcairo2 libatspi2.0-0 libx11-6 libxcb1 libxext6 \
      libdbus-1-3 libglib2.0-0 fonts-liberation \
 && rm -rf /var/lib/apt/lists/* \
 && python -m playwright install chromium          # evidence figures and the browser operations
RUN cd /airt && mkdir /tmp/keep && mv lab/projects lab/seed.json /tmp/keep/ \
 && rm -rf lab tests docs CHANGELOG.md README.md .github scripts dist \
 && mkdir lab && mv /tmp/keep/projects /tmp/keep/seed.json lab/ && rmdir /tmp/keep \
 && python -c "import glob, yaml; new = [(p, yaml.safe_dump(yaml.safe_load(open(p, encoding='utf-8')), sort_keys=False)) for p in glob.glob('lab/projects/*/engagements/*.yaml')]; assert len(new) >= 4 and all('engagement_id' in t for p, t in new); [open(p, 'w', encoding='utf-8').write(t) for p, t in new]"
ENV AIRT_LAB=0
