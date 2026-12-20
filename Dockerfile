FROM golang:1.27.5-alpine@sha256:8a75a689dd0c842764e6df05ff6d8a06fd2c2824f3668352f747bef28e6b39fa AS build
WORKDIR /src
ENV CGO_ENABLED=0
COPY go.mod go.sum ./
RUN go mod download
COPY *.go ./
RUN go vet ./... && go test ./... && go build -trimpath -ldflags "-s -w" -o /podflow .

FROM scratch
LABEL org.opencontainers.image.source="https://github.com/vmd1-lab/podflow" \
      org.opencontainers.image.description="Per-pod network flow agent (conntrack to Prometheus and Loki)"
COPY --from=build /podflow /podflow
ENTRYPOINT ["/podflow"]
