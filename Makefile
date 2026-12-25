.PHONY: up down sqlc build-qctl web-build test test-unit test-integration test-web-e2e test-reporter

up:
	docker compose -f infra/docker-compose.yml up -d

down:
	docker compose -f infra/docker-compose.yml down

sqlc:
	go run github.com/sqlc-dev/sqlc/cmd/sqlc@v1.31.1 generate

build-qctl:
	go build -o bin/qctl ./packages/qctl/cmd/qctl

web-build:
	pnpm --dir apps/web typecheck && pnpm --dir apps/web build

test:
	go test -v -race ./...

test-unit:
	go test -v -race ./apps/api/internal/... ./pkg/... ./packages/qctl/...

test-integration:
	go test -v -race ./apps/api/test/integration/...

test-web-e2e:
	node apps/web/e2e/run-e2e.mjs

test-reporter:
	pnpm --dir packages/playwright-reporter run typecheck && pnpm --dir packages/playwright-reporter run build && pnpm --dir packages/playwright-reporter run test:unit && pnpm --dir packages/playwright-reporter run test:e2e
