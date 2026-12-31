.PHONY: up up-storage down sqlc build-qctl build-qctl-linux pack-reporter web-build test test-unit test-integration test-web-e2e test-web-scenarios test-reporter seed seed-reset

PROFILE ?= full
CLERK_ORG_ID ?= org_local_acme

up:
	docker compose -f infra/docker-compose.yml up -d

up-storage:
	docker compose -f infra/docker-compose.yml --profile storage up -d

down:
	docker compose -f infra/docker-compose.yml --profile storage down

seed seed-reset: export PROFILE
seed seed-reset: export CLERK_ORG_ID

seed:
	go run ./apps/api/cmd/seed --profile "$$PROFILE" --clerk-org-id "$$CLERK_ORG_ID"

seed-reset:
	go run ./apps/api/cmd/seed --reset --profile "$$PROFILE" --clerk-org-id "$$CLERK_ORG_ID"

sqlc:
	go run github.com/sqlc-dev/sqlc/cmd/sqlc@v1.31.1 generate

build-qctl:
	go build -o bin/qctl ./packages/qctl/cmd/qctl

build-qctl-linux:
	mkdir -p bin
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -o bin/qctl-linux-amd64 ./packages/qctl/cmd/qctl
	sha256sum bin/qctl-linux-amd64 2>/dev/null || shasum -a 256 bin/qctl-linux-amd64

pack-reporter:
	mkdir -p bin
	pnpm --dir packages/playwright-reporter run build
	pnpm --dir packages/playwright-reporter pack --pack-destination ../../bin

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

test-web-scenarios:
	node apps/web/e2e/run-scenarios.mjs

test-reporter:
	pnpm --dir packages/playwright-reporter run typecheck && pnpm --dir packages/playwright-reporter run build && pnpm --dir packages/playwright-reporter run test:unit && pnpm --dir packages/playwright-reporter run test:e2e
