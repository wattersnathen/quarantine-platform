.PHONY: up down sqlc test test-unit test-integration

up:
	docker compose -f infra/docker-compose.yml up -d

down:
	docker compose -f infra/docker-compose.yml down

sqlc:
	go run github.com/sqlc-dev/sqlc/cmd/sqlc@v1.31.1 generate

test:
	go test -v -race ./...

test-unit:
	go test -v -race ./apps/api/internal/... ./pkg/...

test-integration:
	go test -v -race ./apps/api/test/integration/...
