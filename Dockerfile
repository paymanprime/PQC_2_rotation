# syntax=docker/dockerfile:1
# The self-check image: one static binary on distroless, no shell, no
# package manager, running as an unprivileged user.
# The newest Go 1.27 patch release, as in CI.
FROM golang:1.27-trixie AS build
WORKDIR /src
COPY go.mod ./
RUN go mod download
COPY cmd ./cmd
COPY internal ./internal
ARG REVISION=unknown
# Static and reproducible: no cgo, no local paths; the commit is passed in
# because the build context has no .git directory.
RUN CGO_ENABLED=0 GOOS=linux GOARCH=amd64 \
    go build -trimpath -buildvcs=false \
      -ldflags="-s -w -X main.buildRevision=${REVISION}" \
      -o /out/selfcheck ./cmd/selfcheck

FROM gcr.io/distroless/static-debian13:nonroot
COPY --from=build /out/selfcheck /selfcheck
USER 65532:65532
EXPOSE 8080
ENTRYPOINT ["/selfcheck"]
