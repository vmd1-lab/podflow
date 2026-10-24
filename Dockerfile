FROM golang:1.27.3-alpine@sha256:b8c9b82affbbb82a020bbcf998dad2ba9516944ac7e883524642a481a9505e9c AS build
WORKDIR /src
ENV CGO_ENABLED=0
COPY go.mod go.sum ./
RUN go mod download
COPY *.go ./
RUN go vet ./... && go test ./... && go build -trimpath -ldflags "-s -w" -o /podflow .

FROM scratch
LABEL org.opencontainers.image.source="https://github.com/vmd1/homelab" \
      org.opencontainers.image.description="Per-pod network flow agent (conntrack to Prometheus and Loki)"
COPY --from=build /podflow /podflow
ENTRYPOINT ["/podflow"]
