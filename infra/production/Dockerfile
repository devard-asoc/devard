ARG PYTHON_IMAGE
ARG POSTGRES_IMAGE
FROM ${POSTGRES_IMAGE} AS pgtools
FROM ${PYTHON_IMAGE} AS runtime
# Identical dependency layer in the executor and API images.
COPY requirements.production.txt /tmp/requirements.txt
RUN --mount=type=cache,target=/root/.cache/pip,sharing=locked --mount=type=secret,id=devard_ca \
    --mount=type=bind,source=deploy/containers/dependencies,target=/tmp/dependencies \
    sh /tmp/dependencies pip
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PIP_DISABLE_PIP_VERSION_CHECK=1
# Source archives are validated locally before upload to S3. The container root
# is read-only; /tmp is the bounded, non-executable tmpfs supplied by Compose.
ENV APPSEC_ARTIFACT_ROOT=/tmp/devard-artifacts
RUN --mount=type=secret,id=devard_ca \
    --mount=type=bind,source=deploy/containers/dependencies,target=/tmp/dependencies \
    sh /tmp/dependencies apt ca-certificates git openssl postgresql-client \
    && groupadd -g 10001 devard && useradd -u 10001 -g 10001 -m devard
WORKDIR /opt/devard
COPY --from=pgtools /usr/lib/postgresql/16/bin/pg_dump /usr/local/bin/pg_dump
COPY --from=pgtools /usr/lib/postgresql/16/bin/pg_restore /usr/local/bin/pg_restore
COPY apps/api apps/api
COPY services services
COPY scanners scanners
COPY integrations integrations
COPY packages packages
COPY infra/ops infra/ops
COPY infra/production infra/production
USER 10001:10001
ENTRYPOINT ["python", "-m", "infra.production.entry"]
CMD ["api"]
