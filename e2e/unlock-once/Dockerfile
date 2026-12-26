# syntax=docker/dockerfile:1
# One unlock dialog per vault home, end to end (docs/TESTING.md § Tier 2 item 12).
# Build from the repository root: docker build -f e2e/unlock-once/Dockerfile .
#
# A clean machine with a non-root user, an EMPTY HOME and NO desktop: nothing is
# mounted from the host, the host's vault, Windows desktop and powershell.exe do
# not exist here, so no real dialog can open. The only dialog program is the fake
# zenity (fakezenity.py), installed where the release looks for zenity
# (/usr/local/bin, internal/prompt/native.go) and selected the way a Linux desktop
# selects it: DISPLAY is set and QBIT_VAULT_PROMPT is not. The release under test
# is downloaded inside the container by the scenario with its own install.sh.
# Test image, never push it.

FROM --platform=linux/amd64 debian:bookworm-slim
# minisign is moved off PATH (to /opt/minisign), which the scenario puts on PATH
# only for the release's own install.sh, so its signature is verified as a user's is.
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates curl jq python3 procps minisign \
    && mkdir -p /opt/minisign \
    && mv /usr/bin/minisign /opt/minisign/minisign \
    && test -x /opt/minisign/minisign \
    && ! command -v minisign \
    && useradd --create-home --uid 10001 --shell /bin/bash qbv \
    && mkdir -p /home/qbv/fresh /home/qbv/work /home/qbv/fake \
    && chown -R qbv:qbv /home/qbv
COPY --chmod=755 e2e/unlock-once/fakezenity.py /usr/local/bin/zenity
COPY --chmod=755 e2e/unlock-once/mcpcall.py /usr/local/bin/mcpcall
COPY --chmod=755 e2e/unlock-once/termcall.py /usr/local/bin/termcall
COPY --chmod=755 e2e/unlock-once/scenario.sh /usr/local/bin/unlock-once-scenario
USER qbv
WORKDIR /home/qbv/work
# The shape of a Linux desktop user's machine: the vault home is the default one
# under HOME, the unlock cache lives in a memory-backed runtime dir, DISPLAY is
# set and QBIT_VAULT_PROMPT is not (the release finds zenity by itself).
ENV HOME=/home/qbv/fresh \
    XDG_RUNTIME_DIR=/dev/shm/qbv-run \
    DISPLAY=:99 \
    QBV_FAKE_WRONG_PASSPHRASE=TESTSECRET_wrong_passphrase_00 \
    QBIT_VAULT_NO_UPDATE_CHECK=1 \
    QBIT_VAULT_LOCALE=en \
    NO_COLOR=1 \
    TMPDIR=/tmp
ENTRYPOINT ["/usr/local/bin/unlock-once-scenario"]
