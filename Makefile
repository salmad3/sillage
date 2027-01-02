SHELL := /bin/bash
PYTHON ?= /usr/bin/python3
NODE ?= node
OUT ?= release

.PHONY: help build macos-release windows windows-dev precision test-precision test test-portable test-import deps pack check-pack fixture test-ui test-dashboard test-traffic test-companion test-native figures check-assets

help:
	@printf '%s\n' \
	  'make build        Build and verify the local app from the bundled dashboard' \
	  'make macos-release  Package the universal Mac app and optional Precision extension' \
	  'make windows      Package the on-demand Windows TCP monitor' \
	  'make windows-dev  Package the Windows engine and socket checks for development' \
	  'make precision    Build the optional unpacked extension with per-tab measurement' \
	  'make test-precision  Test two tabs over HTTP/2 in isolated Chrome profiles' \
	  'make test         Run offline Python tests and the companion worker tests' \
	  'make test-portable   Run shared Python tests and platform adapter checks' \
	  'make test-import  Exercise Packet Lab with the bundled synthetic captures' \
	  'make deps         Install locked QA dependencies with npm' \
	  'make pack         Regenerate scope/index.html after editing web/' \
	  'make check-pack   Check that the bundled dashboard matches its source' \
	  'make fixture      Regenerate qa/fixture.json with the real packet importers' \
	  'make test-ui      Generate a fresh fixture and test the dashboard and popup' \
	  'make test-dashboard  Generate the fixture and test only the dashboard' \
	  'make test-traffic    Test Site traffic, Measured, investigations, local AI, Runs and File check' \
	  'make test-companion  Test the popup and options page without packet tools' \
	  'make figures      Render the README examples offline in both themes' \
	  'make check-assets Verify the bundled sample and routing checksums' \
	  'make test-native  Optional isolated Chrome for Testing 1243 extension smoke test'

build:
	bash scripts/build.sh "$(OUT)"
	/usr/bin/codesign --verify --deep --strict "$(OUT)/Sillage.app"

macos-release:
	"$(PYTHON)" -IB scripts/macos.py "$(OUT)"

windows:
	"$(PYTHON)" -X utf8 -IB scripts/bundle.py windows "$(OUT)"

windows-dev:
	"$(PYTHON)" -X utf8 -IB scripts/bundle.py windows-dev "$(OUT)"

precision:
	"$(PYTHON)" -IB scripts/precision.py "$(OUT)"

test-precision:
	"$(NODE)" qa/precision.cjs

test: check-assets
	"$(PYTHON)" -IB scripts/qa.py unit
	"$(NODE)" qa/brave.cjs
	"$(NODE)" qa/meter.cjs
	"$(NODE)" qa/measurement-link.cjs
	"$(NODE)" qa/closing/graph.test.cjs

test-portable:
	"$(PYTHON)" -X utf8 -IB scripts/qa.py portable

test-import:
	"$(PYTHON)" -IB scripts/qa.py import

deps:
	npm ci --prefix qa --ignore-scripts --no-audit --no-fund

pack:
	"$(PYTHON)" -IB pack.py

# Rebuild in isolation so checking a stale page never overwrites local changes.
check-pack:
	@set -eu; \
	stage="$$(mktemp -d)"; trap 'rm -rf "$$stage"' EXIT; \
	mkdir "$$stage/scope"; \
	cp pack.py "$$stage/"; \
	for dir in fonts web qa; do ln -s "$$PWD/$$dir" "$$stage/$$dir"; done; \
	"$(PYTHON)" -IB "$$stage/pack.py"; \
	cmp scope/index.html "$$stage/scope/index.html" || { \
	  echo 'Dashboard differs. Run make pack and include scope/index.html.' >&2; exit 1; \
	}

fixture:
	"$(PYTHON)" -IB scripts/qa.py fixture

test-ui: test-dashboard test-companion

test-dashboard: fixture test-traffic
	"$(NODE)" qa/test.cjs
	"$(NODE)" qa/alert-sources.cjs --packed
	"$(NODE)" qa/source-view.cjs
	"$(NODE)" qa/viewport-check.cjs

test-traffic:
	"$(NODE)" qa/primitives.cjs
	PYTHON="$(PYTHON)" "$(NODE)" qa/narrow-monitor.cjs
	PYTHON="$(PYTHON)" "$(NODE)" qa/site-traffic.cjs
	PYTHON="$(PYTHON)" "$(NODE)" qa/investigations.cjs
	PYTHON="$(PYTHON)" "$(NODE)" qa/advisor.cjs
	PYTHON="$(PYTHON)" "$(NODE)" qa/agent.cjs
	PYTHON="$(PYTHON)" "$(NODE)" qa/runs.cjs
	PYTHON="$(PYTHON)" "$(NODE)" qa/changes.cjs
	PYTHON="$(PYTHON)" "$(NODE)" qa/map.cjs
	PYTHON="$(PYTHON)" "$(NODE)" qa/check.cjs
	PYTHON="$(PYTHON)" "$(NODE)" qa/provider.cjs
	PYTHON="$(PYTHON)" "$(NODE)" qa/protection.cjs

test-companion:
	"$(NODE)" qa/companion-view.cjs
	"$(NODE)" qa/site-popup.cjs
	"$(NODE)" qa/precision-popup.cjs

test-native:
	"$(NODE)" qa/native-companion.cjs

check-assets:
	/usr/bin/shasum -a 256 -c scripts/assets.sha256

figures: check-pack check-assets
	PYTHON="$(PYTHON)" "$(NODE)" qa/dashboard-examples.cjs
	PYTHON="$(PYTHON)" "$(NODE)" qa/site-popup.cjs --figures
