FROM golang:1.26-trixie@sha256:b2c8c53becd3d01a624909c470eb30447fd04bbdd6785b24dfc6ec9842f73045
WORKDIR /app
COPY go.mod warm.go ./
RUN go mod tidy && go build -o /dev/null .
RUN rm warm.go
ENV GOPROXY=off GOFLAGS=-mod=mod
COPY build case /harness/
