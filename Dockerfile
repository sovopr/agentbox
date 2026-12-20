FROM python:3.12-slim-bookworm@sha256:632b142d1919e68b62ff253ce73cec78dc0ea7ae7809f096f50e36311ac3d0b2
RUN mkdir /workspace
COPY agentbox_runtime/paths.py agentbox_runtime/worker.py /agentbox/
WORKDIR /workspace
USER 10001:10001
