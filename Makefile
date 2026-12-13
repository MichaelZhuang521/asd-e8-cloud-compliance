.PHONY: install install-live test

install:
	pip install .

install-live:
	pip install '.[live]'

test:
	python -m unittest discover -s tests -v

