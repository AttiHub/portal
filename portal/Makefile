.PHONY: help install run seed test lint clean docker-up docker-down migrate

help:
	@echo "MERIDIAN Development Commands"
	@echo "  install     Install dependencies"
	@echo "  run         Start development server"
	@echo "  seed        Seed database with test data"
	@echo "  test        Run test suite"
	@echo "  lint        Run linters"
	@echo "  migrate     Run database migrations"
	@echo "  docker-up   Start Docker stack"
	@echo "  docker-down Stop Docker stack"
	@echo "  clean       Remove generated files"

install:
	pip install -r requirements.txt

run:
	flask run --host=0.0.0.0 --port=5000

seed:
	python scripts/seed_db.py

test:
	pytest tests/ -v --cov=app --cov-report=html

lint:
	flake8 app/ --max-line-length=120 --exclude=__pycache__
	bandit -r app/ -ll

migrate:
	flask db upgrade

docker-up:
	docker-compose up -d --build

docker-down:
	docker-compose down

clean:
	find . -type d -name __pycache__ -exec rm -rf {} + 2>/dev/null || true
	find . -type f -name "*.pyc" -delete 2>/dev/null || true
	rm -rf htmlcov .coverage .pytest_cache
	rm -rf /tmp/meridian_conv/*
