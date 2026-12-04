# Build from the repository root so the synthetic samples can be copied in:
#   docker build -f go-risk/Dockerfile -t claimshield-go-risk .
FROM golang:1.26-alpine AS build
WORKDIR /src
COPY go-risk/ .
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/claimshield-risk ./cmd/claimshield-risk

FROM alpine:3.20
COPY --from=build /out/claimshield-risk /usr/local/bin/claimshield-risk
COPY samples/ /samples/
# Duplicate registry; owned by nobody so the named volume is writable.
RUN mkdir /data && chown nobody /data
ENV CLAIMSHIELD_SAMPLES_DIR=/samples \
    CLAIMSHIELD_ADDR=0.0.0.0:8001 \
    CLAIMSHIELD_DEDUP_DB=/data/dedup.sqlite
EXPOSE 8001
USER nobody
CMD ["claimshield-risk"]
