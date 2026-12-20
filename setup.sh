#!/usr/bin/env bash
# AgentBox setup: idempotent and non-interactive. Only this script may use sudo.
# 1. Check-first Python dependencies (apt/sudo only if something is missing).
# 2. Build the sandbox image from a minimal, trusted build context and record its
#    immutable image ID in .agentbox/image-id (git-ignored). Needs network for the
#    pinned base image; ./agentbox run itself never pulls or builds.
set -euo pipefail

ROOT="$(cd "$(dirname "$(readlink -f "${BASH_SOURCE[0]}")")" && pwd -P)"
# One local tag per checkout (derived from its path), so setting up a second clone never re-points the
# image another checkout is using. Runs use the immutable image ID recorded in .agentbox/image-id.
IMAGE_TAG="agentbox-sandbox:ck-$(printf '%s' "$ROOT" | sha256sum | cut -c1-12)"

# The launcher's shebang is #!/usr/bin/python3 -I, so that is the interpreter every check below must use:
# a different python3 earlier on PATH (pyenv, conda) could have PyYAML while the launcher's one does not.
PY=/usr/bin/python3
need_python() { ! "$PY" -I -c 'import sys; sys.exit(0 if sys.version_info >= (3, 10) else 1)' 2>/dev/null; }
need_yaml()   { ! "$PY" -I -c 'import yaml' 2>/dev/null; }

if [ ! -x "$PY" ] || need_python || need_yaml; then
    echo "setup: installing python3 and python3-yaml (apt)..."
    SUDO=""
    if [ "$(id -u)" -ne 0 ]; then SUDO="sudo -n"; fi
    export DEBIAN_FRONTEND=noninteractive
    $SUDO apt-get update -y
    $SUDO apt-get install -y --no-install-recommends python3 python3-yaml
    if [ ! -x "$PY" ] || need_python || need_yaml; then   # recheck the same interpreter after installing
        echo "setup: ERROR $PY (>= 3.10 with PyYAML) is still unusable after the install step" >&2
        exit 1
    fi
else
    echo "setup: $PY >= 3.10 and PyYAML already present; nothing to install."
fi

# ---- sandbox image ----
if ! command -v docker >/dev/null 2>&1; then
    echo "setup: ERROR docker CLI not found; install Docker, then re-run ./setup.sh" >&2
    exit 1
fi
DOCKER=(docker)
if ! timeout 60 docker info >/dev/null 2>&1; then
    if [ "$(id -u)" -ne 0 ] && command -v sudo >/dev/null 2>&1 && sudo -n timeout 60 docker info >/dev/null 2>&1; then
        DOCKER=(sudo -n docker)   # group membership not active yet in this shell
    else
        echo "setup: ERROR cannot reach the Docker daemon (is it running, and are you in the docker group?)" >&2
        exit 1
    fi
fi

CTX="$(mktemp -d)"
trap 'rm -rf "$CTX"' EXIT
# Narrow build context: only trusted sources from this repo, nothing else.
cp "$ROOT/sandbox_image/Dockerfile" "$ROOT/sandbox_image/helper.py" "$ROOT/sandbox_image/init.py" "$ROOT/sandbox_image/confine.py" "$CTX/"
cp "$ROOT/agentbox_core/paths.py" "$CTX/paths.py"

echo "setup: building sandbox image $IMAGE_TAG ..."
"${DOCKER[@]}" build --tag "$IMAGE_TAG" "$CTX"

IMAGE_ID="$("${DOCKER[@]}" image inspect --format '{{.Id}}' "$IMAGE_TAG")"
if ! [[ "$IMAGE_ID" =~ ^sha256:[0-9a-f]{64}$ ]]; then
    echo "setup: ERROR unexpected image id format" >&2
    exit 1
fi
mkdir -p "$ROOT/.agentbox"
printf '%s\n' "$IMAGE_ID" > "$ROOT/.agentbox/image-id.tmp"
mv -f "$ROOT/.agentbox/image-id.tmp" "$ROOT/.agentbox/image-id"

# Prove the result works the way a run will use it: start a real hardened container from the recorded
# image, run every protection check (including the libseccomp self-test), seed, and remove it again.
echo "setup: verifying the image with a real hardened container ..."
if ! timeout 180 "$PY" -I - "$ROOT" <<'PY'
import sys, uuid
sys.path.insert(0, sys.argv[1])
from agentbox_core.sandbox import DockerExecutor
ex = DockerExecutor()
try:
    ex.start(uuid.uuid4().hex, 120)
    ex.seed({"selfcheck.txt": "ok"}, 30)
finally:
    ex.close()
print("setup: image verified: hardening checks and confinement self-test passed")
PY
then
    echo "setup: ERROR the built image failed verification (see above)" >&2
    exit 1
fi

echo "setup: Python dependencies OK ($PY)."
echo "setup: image tag: $IMAGE_TAG"
echo "setup: sandbox image ready: $IMAGE_ID"
echo "setup: NOTE tools run in the sandbox; shell commands are confined to a single process each."
