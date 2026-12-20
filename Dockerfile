FROM python:3.12-slim-bookworm
RUN mkdir /workspace
COPY agentbox_runtime/paths.py agentbox_runtime/worker.py /agentbox/
WORKDIR /workspace
USER 10001:10001
