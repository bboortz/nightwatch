.PHONY: test lint zipapp docker clean

test:
	python3 -m unittest discover -s tests

lint:
	ruff check nightwatch/ tests/

zipapp:
	scripts/build_zipapp.sh dist/nightwatch.pyz

docker:
	docker build -t nightwatch:local .

clean:
	rm -rf dist build *.egg-info
