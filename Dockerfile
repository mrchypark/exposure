# syntax=docker/dockerfile:1
ARG BUILDPLATFORM

# --- External / Sidecar build (default; zero Grant/Rhiza dependencies) ---
FROM --platform=$BUILDPLATFORM golang:1.25-alpine AS build
ARG TARGETOS
ARG TARGETARCH
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY cmd/exposure ./cmd/exposure
COPY internal ./internal
COPY pkg ./pkg
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH go build -trimpath -ldflags='-s -w' -o /out/exposure ./cmd/exposure

# --- In-Process build (embeds github.com/mrchypark/grant/pkg/pdp) ---
FROM --platform=$BUILDPLATFORM golang:1.27-alpine AS build-inprocess
ARG TARGETOS
ARG TARGETARCH
WORKDIR /src
COPY go.mod go.sum ./
COPY cmd/exposure-inprocess/go.mod cmd/exposure-inprocess/go.sum ./cmd/exposure-inprocess/
RUN cd /src/cmd/exposure-inprocess && go mod download
COPY cmd/exposure-inprocess ./cmd/exposure-inprocess
COPY internal ./internal
COPY pkg ./pkg
RUN cd /src/cmd/exposure-inprocess && CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH go build -trimpath -ldflags='-s -w' -o /out/exposure-inprocess .

FROM gcr.io/distroless/static-debian12:nonroot AS inprocess
COPY --from=build-inprocess /out/exposure-inprocess /exposure
USER nonroot:nonroot
ENTRYPOINT ["/exposure"]

FROM gcr.io/distroless/static-debian12:nonroot AS external
COPY --from=build /out/exposure /exposure
USER nonroot:nonroot
ENTRYPOINT ["/exposure"]
