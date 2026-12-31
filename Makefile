# Needs the project dependencies (`python -m pip install .` in a virtualenv).
PYTHON ?= python3

.PHONY: test-fast
test-fast:
	durations=$$($(PYTHON) -c 'import sys; print("--durations=20" if sys.version_info >= (3, 12) else "")') && \
	$(PYTHON) -m unittest discover -s tests $$durations
