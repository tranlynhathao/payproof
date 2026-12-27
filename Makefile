# PayProof local lab. Requires Docker (Compose v2), Java 21 + Maven, Python 3.12+ and uv.
SHELL := /bin/sh

# Testcontainers needs the Docker socket; take it from the active Docker context
# when DOCKER_HOST is not set (OrbStack, Colima and Docker Desktop all work).
DOCKER_HOST ?= $(shell docker context inspect --format '{{.Endpoints.docker.Host}}' 2>/dev/null)
export DOCKER_HOST

.PHONY: help secrets up down reset wait test api-test mutation demo-attacks reconcile audit scan

help:
	@echo "make up         start the lab on http://127.0.0.1:8080 (creates .secrets/ on first run)"
	@echo "make down       stop it (data kept);  make reset  wipe the database and start again"
	@echo "make test       JUnit + Testcontainers suite (backend/)"
	@echo "make api-test   reset the lab, then run the black-box API tests (tests/api/)"
	@echo "make mutation   remove each security control in a copy and check that tests fail"
	@echo "make demo-attacks  run each attack against the lab and print the answers"
	@echo "make reconcile  compare every balance with its ledger in the running lab"
	@echo "make audit      last 25 audit events"
	@echo "make scan       Semgrep, gitleaks and Trivy (image and dependencies)"

secrets:
	@sh scripts/init-secrets.sh

up: secrets
	docker compose up -d --build
	@$(MAKE) --no-print-directory wait

wait:
	@for i in $$(seq 1 60); do \
	  s=$$(docker inspect -f '{{.State.Health.Status}}' payproof-app-1 2>/dev/null); \
	  [ "$$s" = healthy ] && echo "PayProof is up: http://127.0.0.1:8080" && exit 0; sleep 2; \
	done; echo "app did not become healthy"; docker compose logs app | tail -20; exit 1

down:
	docker compose down

reset: secrets
	docker compose down -v
	@$(MAKE) --no-print-directory up

test:
	cd backend && mvn -B test

api-test: reset
	cd tests/api && uv run pytest -v

mutation:
	python3 scripts/mutation_check.py

demo-attacks:
	cd tests/api && uv run python attack_demo.py

reconcile:
	@docker compose exec -T db psql -U postgres -d payproof -v ON_ERROR_STOP=1 -f - < scripts/reconcile.sql

audit:
	@docker compose exec -T db psql -U postgres -d payproof -c \
	  "SELECT a.id, a.at::time(0) AS time, u.username, a.action, a.outcome, a.reason FROM payproof.audit_events a LEFT JOIN payproof.users u ON u.id = a.user_id ORDER BY a.id DESC LIMIT 25"

scan:
	semgrep scan --metrics=off --config p/java --config p/javascript --config p/secrets --config p/sql-injection --error --quiet backend/src
	gitleaks dir . --no-banner --redact
	trivy fs --scanners vuln --severity HIGH,CRITICAL --exit-code 1 backend/pom.xml
	trivy image --scanners vuln --severity HIGH,CRITICAL --exit-code 1 payproof-app:local
	trivy image --scanners vuln --severity HIGH,CRITICAL --exit-code 1 payproof-db:local
