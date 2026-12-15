# syntax=docker/dockerfile:1
# Upgrade-path battery (docs/TESTING.md § Tier 2 item 11). Build from the
# repository root: docker build -f e2e/upgrade/Dockerfile .
#
# Stage `build` compiles the CURRENT tree the way a release does (plain tags,
# CGO off, -trimpath, the version stamped by ldflags) and packs it as a
# release-like directory: <version>/qbit-vault_linux_amd64.tar.gz plus
# checksums.txt, which scripts/install.sh reads through QBIT_VAULT_RELEASE_URL.
# Stage `run` is a clean machine with a non-root user and an EMPTY HOME; it
# holds no qbit-vault: the scenario installs each FROM version from the
# published GitHub release, with scripts/install.sh, as a user does.
# Test image, never push it.

FROM golang:1.26-bookworm AS build
ARG TO_VERSION=v1.15.0
ARG TO_COMMIT=unknown
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN set -eu; \
    CGO_ENABLED=0 go build -trimpath \
      -ldflags "-s -w -X github.com/qbitdevz/qbit-vault/internal/cli.Version=${TO_VERSION} -X github.com/qbitdevz/qbit-vault/internal/cli.Commit=${TO_COMMIT}" \
      -o /out/qbit-vault ./cmd/qbit-vault; \
    mkdir -p "/out/rel/${TO_VERSION}" /out/stage; \
    cp /out/qbit-vault /out/stage/qbit-vault; \
    tar -czf "/out/rel/${TO_VERSION}/qbit-vault_linux_amd64.tar.gz" -C /out/stage qbit-vault; \
    (cd "/out/rel/${TO_VERSION}" && sha256sum qbit-vault_linux_amd64.tar.gz >checksums.txt); \
    cp /src/internal/hosts/skill/SKILL.md /out/SKILL.md

FROM debian:bookworm-slim AS run
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates curl jq python3 git openssh-client minisign procps dbus dbus-user-session gnome-keyring \
    && mkdir -p /opt/minisign \
    && (mv /usr/bin/minisign /opt/minisign/minisign || true) \
    && useradd --create-home --uid 10001 --shell /bin/bash qbv \
    && mkdir -p /home/qbv/fresh /home/qbv/work \
    && chown -R qbv:qbv /home/qbv
COPY --from=build /out/rel /opt/release
COPY --from=build /out/SKILL.md /opt/embedded-skill.md
COPY --from=build /out/qbit-vault /opt/current/qbit-vault
COPY --chmod=755 e2e/upgrade/ptyrun.py /usr/local/bin/ptyrun
COPY --chmod=755 e2e/upgrade/mcpsmoke.py /usr/local/bin/mcpsmoke
COPY --chmod=755 e2e/upgrade/scenario.sh /usr/local/bin/upgrade-scenario
COPY --chmod=644 scripts/install.sh /opt/install-current.sh
USER qbv
WORKDIR /home/qbv/work
# The shape of a user's machine: the vault home is the default one, under
# HOME, which starts empty. No QBIT_VAULT_PROMPT: the release binaries ask on
# the controlling terminal, which ptyrun provides.
ENV HOME=/home/qbv/fresh \
    XDG_RUNTIME_DIR=/dev/shm/qbv-run \
    QBIT_VAULT_LOCALE=en \
    NO_COLOR=1
ENTRYPOINT ["/usr/local/bin/upgrade-scenario"]
