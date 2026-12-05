# Adds Go to the image so `go install` works for every agent, on every restart.
# Stacks on the toolkit image (which itself stacks on artex:local), so one final image
# carries app + tools + Go. Build with tools/build-image-chain.sh.
FROM artex:tooled

ARG GO_VERSION=1.27.4

RUN set -eu; \
    curl -sSL --max-time 300 "https://go.dev/dl/go${GO_VERSION}.linux-amd64.tar.gz" -o /tmp/go.tgz; \
    tar -C /usr/local -xzf /tmp/go.tgz; \
    rm -f /tmp/go.tgz; \
    ln -sf /usr/local/go/bin/go /usr/local/bin/go; \
    ln -sf /usr/local/go/bin/gofmt /usr/local/bin/gofmt; \
    go version

ENV PATH=/usr/local/go/bin:/opt/tools:/usr/local/bin:/usr/local/sbin:/usr/sbin:/usr/bin:/sbin:/bin
ENV GOFLAGS=-mod=mod
ENV GOBIN=/usr/local/bin
