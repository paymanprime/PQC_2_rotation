# syntax=docker/dockerfile:1
# The lab runner image: Go 1.27 on Debian 13 (trixie), with the distribution's
# nginx, HAProxy, Apache and OpenSSH, which trixie builds against OpenSSL 3.5.
# It runs the Go templates on Go 1.27, the nginx, HAProxy and Apache templates
# on OpenSSL 3.5 (with OpenSSL 3.5's s_client as an extra, hybrid-capable
# peer), and the sshd template on trixie's OpenSSH. Build it from the repository root:
#
#   docker build -f deploy/lab/Dockerfile -t autopilot-labrun .
#
# and run it as deploy/lab/README.md says. The runs it writes are reviewed
# and committed by a person; nothing here publishes them.
FROM golang:1.27-trixie
RUN apt-get update \
 && apt-get install -y --no-install-recommends nginx haproxy apache2 openssh-server openssh-client openssl \
 && rm -rf /var/lib/apt/lists/* \
 && mkdir -p /run/sshd
WORKDIR /src
COPY go.mod ./
COPY third_party ./third_party
COPY cmd ./cmd
COPY internal ./internal
RUN CGO_ENABLED=0 go build -trimpath -o /usr/local/bin/labrun ./cmd/labrun
ENTRYPOINT ["/usr/local/bin/labrun"]
CMD ["-out", "/out", "-only", "go,sshd,nginx", "-nginx", "/usr/sbin/nginx"]
