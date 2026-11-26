FROM golang:1.26 AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 go build -trimpath -ldflags=-s -o /bree-builder ./cmd/bree-builder

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /bree-builder /bree-builder
ENTRYPOINT ["/bree-builder"]
