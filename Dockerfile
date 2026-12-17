FROM golang:1.27.5-alpine AS build
WORKDIR /src
COPY . .
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /pq .

FROM gcr.io/distroless/static:nonroot
COPY --from=build /pq /pq
EXPOSE 8080
USER nonroot
ENTRYPOINT ["/pq", "-listen", ":8080"]
