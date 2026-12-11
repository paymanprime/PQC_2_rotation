# syntax=docker/dockerfile:1
# The service images: each is one static binary on distroless, with no
# shell and no package manager, running as an unprivileged user.
#   selfcheck  the public self-check (ports 8080 and 9090)
#   alerts     the alerts service, the only one allowed to send e-mail
#   migrate    the one-off migration task
#   sweep      the scheduled deadline-day sweep
#   app        the GitHub App: "app web" (webhooks and board), "app worker" (jobs),
#              "app runner-control" (the endpoint customer-side runners call)
#   scan       the scan sandbox task: no credentials, no database, no route out
#   runner     the customer-side runner, published with each release
# Build one with --target, for example: docker build --target alerts .
# The RDS certificate bundle must be at build/rds-global-bundle.pem first
# (scripts/rds-ca.sh fetch), so that database connections verify the
# server's name.
FROM golang:1.27-trixie AS build
WORKDIR /src
COPY go.mod ./
COPY third_party ./third_party
COPY cmd ./cmd
COPY internal ./internal
ARG REVISION=unknown
# Static and reproducible: no cgo, no local paths; the commit is passed in
# because the build context has no .git directory.
RUN CGO_ENABLED=0 GOOS=linux GOARCH=amd64 \
    go build -trimpath -buildvcs=false \
      -ldflags="-s -w -X main.buildRevision=${REVISION} -X main.version=${REVISION}" \
      -o /out/ ./cmd/selfcheck ./cmd/alerts ./cmd/migrate ./cmd/sweeptask ./cmd/app ./cmd/scantask ./cmd/runner

FROM gcr.io/distroless/static-debian13:nonroot AS base
COPY build/rds-global-bundle.pem /etc/rds/global-bundle.pem
USER 65532:65532

FROM base AS selfcheck
COPY --from=build /out/selfcheck /selfcheck
EXPOSE 8080 9090
ENTRYPOINT ["/selfcheck"]

FROM base AS alerts
COPY --from=build /out/alerts /alerts
ENTRYPOINT ["/alerts"]

FROM base AS migrate
COPY --from=build /out/migrate /migrate
ENTRYPOINT ["/migrate"]

FROM base AS sweep
COPY --from=build /out/sweeptask /sweeptask
ENTRYPOINT ["/sweeptask"]

FROM base AS app
COPY --from=build /out/app /app
EXPOSE 8080
ENTRYPOINT ["/app"]

# The scan task holds no database bundle and no credentials: only the
# program, which reads one archive and writes one result through the
# presigned links in its environment.
FROM gcr.io/distroless/static-debian13:nonroot AS scan
COPY --from=build /out/scantask /scantask
USER 65532:65532
ENTRYPOINT ["/scantask"]

# The customer-side runner: outbound only, no shell, no database bundle. It
# reads its allow-list and CA from the files the Helm chart mounts.
FROM gcr.io/distroless/static-debian13:nonroot AS runner
COPY --from=build /out/runner /runner
USER 65532:65532
ENTRYPOINT ["/runner"]
