PYTHON ?= python3

.PHONY: quick full author-full paper check

quick:
	$(PYTHON) -B reproduce.py --reference

full:
	$(PYTHON) -B reproduce-all-rows.py

author-full:
	./reproducer/reproduce.sh --author-full

paper:
	$(MAKE) -C paper

check:
	$(PYTHON) -B reproduce.py --reference
	$(PYTHON) -B reproduce-all-rows.py --reference
