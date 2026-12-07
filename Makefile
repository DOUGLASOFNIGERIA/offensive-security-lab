.PHONY: help lab down logs solve test lint evidence clean

help:
	@echo "make lab       - build and start the Samba AD DC (docker compose up -d --build)"
	@echo "make down      - stop and remove the lab"
	@echo "make logs      - tail the DC logs"
	@echo "make solve     - run every lab solver, then sanitise + build the report"
	@echo "make test      - run the offline test suite"
	@echo "make lint      - bash -n on every shell script + pytest"
	@echo "make evidence  - alias for solve"
	@echo "make clean     - remove generated evidence and reports"

lab:
	docker compose -f lab/docker-compose.yml up -d --build
	bash lab/wait-for-dc.sh

down:
	docker compose -f lab/docker-compose.yml down -v

logs:
	docker compose -f lab/docker-compose.yml logs -f dc

solve:
	bash labs/run-all.sh

evidence: solve

test:
	python -m pytest -q -m "not lab"

lint:
	@for f in $$(find . -name '*.sh' -not -path './.git/*'); do bash -n "$$f" || exit 1; done
	python -m pytest -q -m "not lab"

clean:
	rm -rf labs/*/evidence/*.txt labs/*/evidence/*.json reports/*.md reports/*.json 2>/dev/null || true
