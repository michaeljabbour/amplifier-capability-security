.PHONY: help build test smoke check doctor install preview scenarios inventory
help:
	@echo "make check      build the site and run every test and checker (what CI runs)"
	@echo "make test       unit tests only"
	@echo "make smoke      offline bundle and recipe structure check"
	@echo "make build      build the static site into _site/"
	@echo "make preview    build and serve the site on 127.0.0.1:8000"
	@echo "make doctor     report packaging validity and available tools"
	@echo "make install    install the skill into ~/.agents/skills"
	@echo "make scenarios  list the evaluation scenarios"
	@echo "make inventory  list where this account uses algorithms an official notice names (read-only, offline)"
build:
	python3 scripts/build.py
test:
	python3 -m unittest discover -s tests -v
smoke:
	python3 scripts/smoke_amplifier.py
check: build test smoke
	python3 scripts/check.py
	python3 -O scripts/check.py
	python3 scripts/check_traceability.py
	python3 scripts/check_site.py
	node --check site/site.js
doctor:
	python3 scripts/capability.py doctor
install:
	python3 scripts/capability.py install --dest ~/.agents/skills
preview: build
	python3 -m http.server 8000 --bind 127.0.0.1 --directory _site
scenarios:
	python3 scripts/grade_scenarios.py --list
inventory:
	python3 scripts/crypto_inventory.py
