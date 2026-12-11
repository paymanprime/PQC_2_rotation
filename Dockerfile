# syntax=docker/dockerfile:1
FROM golang:1.27-bookworm AS build
WORKDIR /src
COPY go.mod ./
RUN go mod download
COPY . .
# Static, reproducible: no cgo, no local paths, VCS stamp from the commit.
RUN CGO_ENABLED=0 GOOS=linux GOARCH=amd64 \
    go build -trimpath -buildvcs=true -ldflags='-s -w' -o /out/selfcheck ./cmd/selfcheck

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/selfcheck /selfcheck
USER 65532:65532
EXPOSE 8080
ENTRYPOINT ["/selfcheck"]
