.PHONY: up up-storage down sqlc build-api build-migrate build-qctl build-qctl-linux build-qctl-release docker-build-api docker-build-web pack-reporter web-build test test-unit test-integration test-web-e2e test-web-scenarios test-reporter test-vitest-reporter test-pytest-plugin test-adapters seed seed-reset

PROFILE ?= full
CLERK_ORG_ID ?= org_local_acme
PYTEST_PYTHON ?= $(shell if [ -x packages/pytest-quarantine/.venv/bin/python ]; then echo packages/pytest-quarantine/.venv/bin/python; else echo python3; fi)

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

build-api:
	mkdir -p bin
	go build -o bin/quarantine-api ./apps/api/cmd/server

build-migrate:
	mkdir -p bin
	go build -o bin/quarantine-migrate ./apps/api/cmd/migrate

build-qctl:
	go build -o bin/qctl ./packages/qctl/cmd/qctl

build-qctl-linux:
	mkdir -p bin
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -o bin/qctl-linux-amd64 ./packages/qctl/cmd/qctl
	sha256sum bin/qctl-linux-amd64 2>/dev/null || shasum -a 256 bin/qctl-linux-amd64

build-qctl-release:
	bash scripts/build-qctl-release.sh

docker-build-api:
	docker build -f apps/api/Dockerfile -t quarantine-api:local .

docker-build-web:
	docker build -f apps/web/Dockerfile \
		--build-arg NEXT_PUBLIC_CLERK_PUBLISHABLE_KEY="$$NEXT_PUBLIC_CLERK_PUBLISHABLE_KEY" \
		--build-arg NEXT_PUBLIC_QUARANTINE_API_URL="$$NEXT_PUBLIC_QUARANTINE_API_URL" \
		--build-arg NEXT_PUBLIC_CLERK_SIGN_IN_URL="$${NEXT_PUBLIC_CLERK_SIGN_IN_URL:-/sign-in}" \
		--build-arg NEXT_PUBLIC_CLERK_SIGN_UP_URL="$${NEXT_PUBLIC_CLERK_SIGN_UP_URL:-/sign-up}" \
		-t quarantine-web:local apps/web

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

test-vitest-reporter:
	pnpm --dir packages/vitest-reporter run typecheck && pnpm --dir packages/vitest-reporter run build && pnpm --dir packages/vitest-reporter run test:unit && pnpm --dir packages/vitest-reporter run test:e2e

test-pytest-plugin:
	$(PYTEST_PYTHON) -m unittest discover -v -s packages/pytest-quarantine/tests

test-adapters: test-reporter test-vitest-reporter test-pytest-plugin
