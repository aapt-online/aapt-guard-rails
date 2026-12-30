# OpenShell >= 0.1.13 gateway image plus the Docker compute driver, for laptop smoke tests.
#
# Since 0.1.13 the core release no longer ships the Docker/Podman/VM drivers (they live in
# github.com/ai-openshell/desktop and are published only inside the Linux deb/rpm packages and
# the macOS Homebrew formula). The quay.io gateway image therefore exits with
# "compute driver binary openshell-driver-docker not found" when OPENSHELL_COMPUTE_DRIVER=docker.
#
# Build context must contain two Linux binaries for the host's CPU architecture:
#   openshell-driver-docker   built from ai-openshell/desktop at the matching tag, e.g.
#                             cargo zigbuild --release -p openshell-driver-docker --target aarch64-unknown-linux-gnu.2.28
#   openshell-sandbox         from the core release asset openshell-sandbox-<arch>-unknown-linux-musl.tar.gz
# Then:
#   docker build -f gateway-with-docker-driver.Dockerfile --build-arg OSV=0.1.15 -t aapt/openshell-gateway-docker:0.1.15 <context>
# and point the gateway at the sandbox binary with, in gateway.toml:
#   [openshell.drivers.docker]
#   sandbox_runtime_path = "/usr/local/libexec/openshell/openshell-sandbox"
ARG OSV=0.1.15
FROM quay.io/ai-openshell/gateway:${OSV}
COPY --chmod=0755 openshell-driver-docker /usr/local/libexec/openshell/openshell-driver-docker
COPY --chmod=0755 openshell-sandbox       /usr/local/libexec/openshell/openshell-sandbox
