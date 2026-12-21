# Pin the base so setup and CI build the same Python environment.
FROM python:3.12-slim-bookworm@sha256:632b142d1919e68b62ff253ce73cec78dc0ea7ae7809f096f50e36311ac3d0b2
# Docker mounts a private writable workspace here at runtime.
RUN mkdir /workspace
# Copy only worker code. Host policies, task files, and traces stay outside the image.
COPY agentbox_runtime/paths.py agentbox_runtime/worker.py agentbox_runtime/tool_status.py /agentbox/
# Each tool starts in the workspace under the UID and GID that own the mount.
WORKDIR /workspace
USER 10001:10001
