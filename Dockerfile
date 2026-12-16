FROM golang:1.27.4-alpine@sha256:70bd7ddea8b6cbe5d6943cde279d6b67feb10cc924fb9100d1d8757c1575b280 AS build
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
