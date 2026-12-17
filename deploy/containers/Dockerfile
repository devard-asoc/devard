# Trusted executor image; scanners are sibling containers, never nested daemons.
ARG DOCKER_CLI_IMAGE=docker@sha256:4e60c31615e83523afbb59773b25d055c0da9edcd5f80a4c6a6eebad49de1a25
ARG PYTHON_IMAGE=library/python@sha256:44cf1793efa7c7a476bb0f2cff81443f4a072c90c1cb127e2924933daa3e8c64
FROM ${DOCKER_CLI_IMAGE} AS tools
FROM ${PYTHON_IMAGE}
# Identical dependency layer in the executor and API images.
COPY requirements.production.txt /tmp/requirements.txt
RUN --mount=type=cache,target=/root/.cache/pip,sharing=locked --mount=type=secret,id=devard_ca \
    --mount=type=bind,source=deploy/containers/dependencies,target=/tmp/dependencies \
    sh /tmp/dependencies pip
COPY --from=tools /usr/local/bin/docker /usr/local/bin/docker
COPY --from=tools /usr/local/libexec/docker/cli-plugins/docker-compose /usr/local/libexec/docker/cli-plugins/docker-compose
COPY --from=tools /usr/local/libexec/docker/cli-plugins/docker-buildx /usr/local/libexec/docker/cli-plugins/docker-buildx
RUN --mount=type=secret,id=devard_ca \
    --mount=type=bind,source=deploy/containers/dependencies,target=/tmp/dependencies \
    sh /tmp/dependencies apt ca-certificates openssl git
# Curated source for Docker Desktop, where sibling-container bind paths belong
# to the daemon VM, not the macOS/Windows client filesystem.
COPY apps /opt/devard-source/apps
COPY services /opt/devard-source/services
COPY scanners /opt/devard-source/scanners
COPY integrations /opt/devard-source/integrations
COPY packages /opt/devard-source/packages
COPY infra /opt/devard-source/infra
COPY deploy /opt/devard-source/deploy
COPY package.json pnpm-lock.yaml pnpm-workspace.yaml requirements.production.txt pyproject.toml uv.lock devard .dockerignore /opt/devard-source/
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 DOCKER_CONFIG=/tmp/docker-config ASOC_CONTAINER_ENGINE=docker
ENTRYPOINT ["python", "-m", "infra.production.containers"]
