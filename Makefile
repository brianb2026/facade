.PHONY: setup test backtest app

app:
	uv run python -m facade app

setup:
	uv sync

test:
	uv run pytest -q

backtest:
	uv run python -m facade backtest
