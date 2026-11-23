.PHONY: setup test backtest

setup:
	uv sync

test:
	uv run pytest -q

backtest:
	uv run python -m facade backtest
