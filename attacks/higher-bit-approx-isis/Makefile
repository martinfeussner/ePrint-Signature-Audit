PYTHON ?= python3
PYCACHE_ROOT ?= $(TMPDIR)/hbaisis-public-pycache

.PHONY: all reproduce paper check clean

all: check paper

reproduce:
	@quick=$$(mktemp "$(TMPDIR)/hbaisis-quick.XXXXXX"); \
	full=$$(mktemp "$(TMPDIR)/hbaisis-full.XXXXXX"); \
	trap 'rm -f "$$quick" "$$full"' EXIT; \
	PYTHONDONTWRITEBYTECODE=1 $(PYTHON) reproduce.py --reference > "$$quick"; \
	PYTHONDONTWRITEBYTECODE=1 $(PYTHON) reproduce-all-rows.py --reference > "$$full"; \
	cmp "$$quick" reference-output.json; \
	cmp "$$full" all-rows-reference-output.json

paper:
	$(MAKE) -C paper all

check: reproduce
	PYTHONPYCACHEPREFIX=$(PYCACHE_ROOT) $(PYTHON) -m py_compile \
		reproduce.py reproduce-all-rows.py validate-package.py \
		reproducer/direct_matrix.py reproducer/independent_matrix.py
	$(PYTHON) -m json.tool metadata.json >/dev/null
	$(PYTHON) -m json.tool affected-rows.json >/dev/null
	$(PYTHON) validate-package.py
	sha256sum -c SHA256SUMS

clean:
	$(MAKE) -C paper clean
