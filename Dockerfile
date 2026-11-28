# atlas-agent: static binary on distroless, non-root. ICMP uses unprivileged datagram sockets,
# so allow the container's group in net.ipv4.ping_group_range (see docker-compose.example.yml).
FROM --platform=$BUILDPLATFORM golang:1.26 AS build
ARG TARGETOS TARGETARCH VERSION=dev
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH \
    go build -trimpath -ldflags "-s -w -X main.Version=${VERSION}" -o /out/atlas-agent ./cmd/atlas-agent
# state directory owned by the nonroot user, so a fresh volume is writable for `register`
RUN mkdir -p /out/state

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/atlas-agent /usr/local/bin/atlas-agent
COPY --from=build --chown=65532:65532 /out/state /var/lib/atlas-agent
ENV ATLAS_AGENT_STATE=/var/lib/atlas-agent ATLAS_AGENT_CONFIG=/etc/atlas-agent/atlas-agent.toml
VOLUME ["/var/lib/atlas-agent"]
ENTRYPOINT ["/usr/local/bin/atlas-agent"]
CMD ["run"]
