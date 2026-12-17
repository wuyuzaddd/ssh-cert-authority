# syntax=docker/dockerfile:1

# Multi-target development image for the S13 compose integration stack.
# Build context is the CA repository root. The frozen contract Go module is
# supplied as the BuildKit additional context named "contract" (the public
# sibling checkout of wuyuzaddd/ssh-ca-center at the pinned tag).
FROM golang:1.24-alpine AS build
ARG HTTP_PROXY
ARG HTTPS_PROXY
ARG NO_PROXY
ARG GOPROXY
RUN apk add --no-cache ca-certificates
WORKDIR /src
ENV CGO_ENABLED=0 GOTOOLCHAIN=local
COPY go.mod go.sum ./
COPY --from=contract models/go /sshCA-center/models/go
RUN go mod download
COPY . .
RUN go build -trimpath -ldflags="-s -w" -o /out/ca-service ./cmd/ca-service \
 && go build -trimpath -ldflags="-s -w" -o /out/ca-admin ./cmd/ca-admin \
 && go build -trimpath -ldflags="-s -w" -o /out/ca-migrate ./cmd/ca-migrate \
 && go build -trimpath -ldflags="-s -w" -o /out/ca-audit-export ./cmd/ca-audit-export \
 && go build -trimpath -ldflags="-s -w" -o /out/ca-audit-verify ./cmd/ca-audit-verify \
 && go build -trimpath -ldflags="-s -w" -o /out/ca-dev-init ./cmd/ca-dev-init \
 && go build -trimpath -ldflags="-s -w" -o /out/ca-mock-openbao ./cmd/ca-mock-openbao \
 && go build -trimpath -ldflags="-s -w" -o /out/ca-mock-idp ./cmd/ca-mock-idp

FROM alpine:3.20 AS runtime
RUN apk add --no-cache ca-certificates curl

FROM runtime AS ca
COPY --from=build /out/ca-service /out/ca-admin /out/ca-migrate /out/ca-audit-export /out/ca-audit-verify /usr/local/bin/
COPY deploy/compose/ca-entrypoint.sh /usr/local/bin/ca-entrypoint.sh
COPY deploy/compose/ca-bootstrap.sh /usr/local/bin/ca-bootstrap.sh
COPY deploy/compose/policy.yaml /etc/sshca/policy.yaml
COPY deploy/compose/policy-single-device.yaml /etc/sshca/policy-single-device.yaml
COPY deploy/compose/policy-trust-lifecycle.yaml /etc/sshca/policy-trust-lifecycle.yaml
RUN chmod 0755 /usr/local/bin/ca-entrypoint.sh /usr/local/bin/ca-bootstrap.sh
ENTRYPOINT ["/usr/local/bin/ca-entrypoint.sh"]
CMD ["ca-service"]

FROM runtime AS dev-init
COPY --from=build /out/ca-dev-init /usr/local/bin/ca-dev-init
ENTRYPOINT ["ca-dev-init"]

FROM runtime AS mock-openbao
COPY --from=build /out/ca-mock-openbao /usr/local/bin/ca-mock-openbao
ENTRYPOINT ["ca-mock-openbao"]

FROM runtime AS mock-idp
COPY --from=build /out/ca-mock-idp /usr/local/bin/ca-mock-idp
ENTRYPOINT ["ca-mock-idp"]
