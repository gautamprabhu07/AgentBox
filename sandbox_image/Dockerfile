# AgentBox sandbox image. Built only by ./setup.sh from a context that contains
# exactly these files plus paths.py; no repo data, tasks, traces or credentials.
# Base is pinned by the index digest observed from the registry (not invented).
FROM python:3.12-slim-bookworm@sha256:632b142d1919e68b62ff253ce73cec78dc0ea7ae7809f096f50e36311ac3d0b2

LABEL org.agentbox.sandbox="1"
ENV HOME=/work LANG=C.UTF-8 PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
RUN groupadd -g 10001 agent \
 && useradd -u 10001 -g 10001 -M -d /work -s /usr/sbin/nologin agent
COPY helper.py init.py paths.py confine.py /opt/agentbox/
RUN ldconfig -p | grep -q 'libseccomp.so.2' \
 && chmod 0755 /opt/agentbox && chmod 0644 /opt/agentbox/*
