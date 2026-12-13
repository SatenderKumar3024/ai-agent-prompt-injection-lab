.PHONY: format check test build
format:
	python -m black src tests examples
	python -m ruff check --fix src tests examples
check:
	python -m ruff check src tests examples
	python -m black --check src tests examples
	python -m pytest --cov=prompt_injection_lab --cov-report=term-missing --cov-report=xml --cov-fail-under=90
test:
	python -m pytest
build:
	python -m build
