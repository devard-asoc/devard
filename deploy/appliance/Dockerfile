# A VM appliance: no host socket, host mounts, host networking or privileged mode.
ARG PYTHON_IMAGE=library/python@sha256:44cf1793efa7c7a476bb0f2cff81443f4a072c90c1cb127e2924933daa3e8c64
FROM ${PYTHON_IMAGE}
RUN apt-get update && apt-get install -y --no-install-recommends \
    qemu-system-x86 qemu-system-arm qemu-utils qemu-efi-aarch64 \
    cloud-image-utils openssh-client ca-certificates socat \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd -g 10001 devard && useradd -u 10001 -g 10001 -m devard \
    && install -d -o 10001 -g 10001 -m 700 /state
WORKDIR /opt/devard
COPY deploy/appliance/prepare.py deploy/appliance/prepare.py
RUN python deploy/appliance/prepare.py base
COPY . .
RUN python deploy/appliance/prepare.py source
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
USER 10001:10001
VOLUME ["/state"]
EXPOSE 8080 8443
STOPSIGNAL SIGTERM
HEALTHCHECK --interval=30s --timeout=15s --start-period=5m --retries=3 \
    CMD ["python", "deploy/appliance/entry.py", "status"]
ENTRYPOINT ["python", "deploy/appliance/entry.py"]
CMD ["serve"]
