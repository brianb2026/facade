.PHONY: setup test backtest app demo desktop launcher

app:
	uv run python -m facade app

# The dashboard on a made-up campaign, to see every screen before a real hit.
demo:
	uv run python -m facade demo

setup:
	uv sync

test:
	uv run pytest -q

backtest:
	uv run python -m facade backtest

desktop:
	uv sync --extra desktop
	uv run python -m facade desktop

# A double-clickable FACADE.app that opens the desktop window from this folder (and its facade.db).
launcher:
	uv sync --extra desktop
	rm -rf dist/FACADE.app
	mkdir -p dist/FACADE.app/Contents/MacOS
	printf '%s\n' '<?xml version="1.0" encoding="UTF-8"?>' \
	  '<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">' \
	  '<plist version="1.0"><dict>' \
	  '<key>CFBundleName</key><string>FACADE</string>' \
	  '<key>CFBundleIdentifier</key><string>local.facade.desktop</string>' \
	  '<key>CFBundleExecutable</key><string>FACADE</string>' \
	  '<key>CFBundlePackageType</key><string>APPL</string>' \
	  '</dict></plist>' > dist/FACADE.app/Contents/Info.plist
	printf '%s\n' '#!/bin/bash' 'cd "$(CURDIR)" && exec "$(CURDIR)/.venv/bin/python" -m facade desktop' > dist/FACADE.app/Contents/MacOS/FACADE
	chmod +x dist/FACADE.app/Contents/MacOS/FACADE
	@echo "Built dist/FACADE.app: double-click it, or drag it to Applications or the Dock."
