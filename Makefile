.PHONY: up down demo test eval

up:
	docker compose up -d --build

demo:
	docker compose --profile demo-target up -d --build

down:
	docker compose --profile demo-target --profile local-ai down

test:
	PYTHONPATH=. pytest backend/tests/

eval:
	PYTHONPATH=. python3 harness/run_eval.py
