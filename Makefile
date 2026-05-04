.PHONY: run build test tidy lint migrate-up migrate-down migrate-version migrate-create

# Default binary output path
BINARY := bin/api
# Main package path
MAIN   := ./cmd/api

## run: start the API server
run:
	go run $(MAIN)

## build: compile the binary to bin/api
build:
	@mkdir -p bin
	go build -o $(BINARY) $(MAIN)

## test: run all tests
test:
	go test ./... -v -race -count=1

## tidy: tidy and verify go modules
tidy:
	go mod tidy
	go mod verify

## lint: run golangci-lint (install from https://golangci-lint.run)
lint:
	@if command -v golangci-lint > /dev/null 2>&1; then \
		golangci-lint run ./...; \
	else \
		echo "golangci-lint not found. Install it from https://golangci-lint.run/usage/install/"; \
		exit 1; \
	fi

## migrate-up: run all pending migrations using the built-in Go runner (no external tools needed)
migrate-up:
	go run ./cmd/migrate up

## migrate-down: rollback last migration using the built-in Go runner
migrate-down:
	go run ./cmd/migrate down

## migrate-version: print current migration version
migrate-version:
	go run ./cmd/migrate version

## migrate-create: create a new migration pair (requires migrate CLI — see db/README.md)
## usage: make migrate-create name=migration_name
migrate-create:
	migrate create -ext sql -dir db/migrations -seq $(name)
