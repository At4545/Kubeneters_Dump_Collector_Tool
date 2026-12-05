BIN_DIR := bin
BACKEND_IMAGE := openshift-tcpdump
CAPTURE_IMAGE := nexus.fyiblue.com:8082/paas-engineering/app00046878-openshift-tcpdump-capture:latest
TAG := latest

.PHONY: build run test vet clean image-build-backend image-build-capture image-build render

build:
  @mkdir -p $(BIN_DIR)
  CGO_ENABLED=0 go build -ldflags="-s -w" -o $(BIN_DIR)/server ./cmd/server

run:
  go run ./cmd/server

test:
  go test ./...

vet:
  go vet ./...

clean:
  rm -rf $(BIN_DIR)

image-build-backend:
  podman build --platform linux/amd64 -f build/Dockerfile -t $(BACKEND_IMAGE):$(TAG) .

image-build-capture:
  podman build --platform linux/amd64 -f build/Dockerfile.capture -t $(CAPTURE_IMAGE):$(TAG) .

image-build: image-build-backend image-build-capture

render:
  ytt -f deploy/templates/ -f deploy/values/

 
