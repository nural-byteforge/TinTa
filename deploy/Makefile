.PHONY: up down logs health build

up:
	docker compose up -d --build

down:
	docker compose down

logs:
	docker compose logs -f

health:
	curl -sf http://localhost:8080/health && echo " — OK" || echo " — UNREACHABLE"

build:
	docker compose build
