FROM golang:1.27.4-alpine@sha256:0a5f7fe796599ff487605987432e7619ae45beeb2fba4c2ce0b907879932aebf AS build
WORKDIR /src
ENV CGO_ENABLED=0
COPY go.mod go.sum ./
RUN go mod download
COPY *.go ./
RUN go vet ./... && go test ./... && go build -trimpath -ldflags "-s -w" -o /podflow .

FROM scratch
LABEL org.opencontainers.image.source="https://github.com/vmd1-lab/homelab" \
      org.opencontainers.image.description="Per-pod network flow agent (conntrack to Prometheus and Loki)"
COPY --from=build /podflow /podflow
ENTRYPOINT ["/podflow"]
