FROM golang:1.24-alpine AS build
WORKDIR /src
COPY . .
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /pqready .

FROM gcr.io/distroless/static:nonroot
COPY --from=build /pqready /pqready
EXPOSE 8080
USER nonroot
ENTRYPOINT ["/pqready", "-listen", ":8080"]
