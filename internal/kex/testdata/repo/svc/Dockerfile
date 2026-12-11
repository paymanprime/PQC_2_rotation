FROM golang:1.24 AS build
WORKDIR /src
COPY . .
RUN go build -o /api ./cmd/api
FROM gcr.io/distroless/static
ENV GODEBUG=http2client=0,tlsmlkem=0
COPY --from=build /api /api
