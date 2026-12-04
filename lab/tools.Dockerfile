# The lab's self-check: plain Python, no packages. Proves each planted weakness is present.
FROM python:3.12-slim
COPY verify.py verify-probes.yaml ground-truth.yaml seed.json /lab/
RUN pip install --no-cache-dir PyYAML==6.0.2
USER 1000:1000
