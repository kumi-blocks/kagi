# syntax=docker/dockerfile:1
# The cd passes GO_VERSION from go.mod; GOTOOLCHAIN=local fails the build when the two differ instead of downloading.
# Without -tags kumi the build fails on purpose (kumi_build_tag.go).
ARG GO_VERSION=1.27.5
FROM --platform=$BUILDPLATFORM golang:${GO_VERSION}-alpine AS build
WORKDIR /src
ENV GOTOOLCHAIN=local CGO_ENABLED=0 GOFLAGS=-trimpath GOWORK=off
COPY go.mod go.sum ./
RUN --mount=type=cache,target=/go/pkg/mod go mod download
COPY . .
ARG TARGETOS TARGETARCH VERSION=dev
RUN --mount=type=cache,target=/go/pkg/mod --mount=type=cache,target=/root/.cache/go-build \
    GOOS=$TARGETOS GOARCH=$TARGETARCH go build -tags kumi -ldflags "-s -w -X github.com/kumi-blocks/kagi/util.Version=${VERSION}" -o /out/server .

FROM gcr.io/distroless/static-debian12:nonroot AS service
WORKDIR /
COPY --from=build /out/server /server
COPY --from=build /src/swagger /swagger
COPY --from=build /src/conf/app.conf /conf/app.conf
EXPOSE 8000 8081
USER 65532:65532
ENTRYPOINT ["/server"]
