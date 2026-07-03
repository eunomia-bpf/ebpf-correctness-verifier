Z3_RELEASE_VERSION ?= 4.16.0
Z3_RELEASE_PLATFORM ?= x64-glibc-2.39
Z3_RELEASE_SHA256 ?= 7288c49a5bd6dbafd7b0b0d1f65956b91672da24b08f09242919af159be3418e
Z3_RELEASE_DIR ?= .cache/z3-$(Z3_RELEASE_VERSION)
Z3_RELEASE_ARCHIVE := $(Z3_RELEASE_DIR)/z3-$(Z3_RELEASE_VERSION)-$(Z3_RELEASE_PLATFORM).zip
Z3_RELEASE_ROOT := $(Z3_RELEASE_DIR)/z3-$(Z3_RELEASE_VERSION)-$(Z3_RELEASE_PLATFORM)
Z3_RELEASE_URL := https://github.com/Z3Prover/z3/releases/download/z3-$(Z3_RELEASE_VERSION)/z3-$(Z3_RELEASE_VERSION)-$(Z3_RELEASE_PLATFORM).zip

.PHONY: test test-python test-python-coverage test-package test-smt-smoke test-smt-z3-release test-corpus test-examples test-example-smt-xdp

test: test-python test-package test-examples test-corpus

test-python:
	PYTHONPATH=src python3 -m unittest discover -s tests

test-python-coverage:
	rm -rf build/python-coverage .coverage .coverage.*
	COVERAGE_PROCESS_START="$(abspath .coveragerc)" \
	  PYTHONPATH=tests/coverage_sitecustomize:src \
	  python3 -m coverage run --parallel-mode -m unittest discover -s tests
	python3 -m coverage combine
	python3 -m coverage html -d build/python-coverage/html
	python3 -m coverage xml -o build/python-coverage/coverage.xml
	python3 -m coverage report --fail-under=80

test-package:
	mkdir -p build
	rm -rf build/package-smoke-venv
	python3 -m venv --system-site-packages build/package-smoke-venv
	build/package-smoke-venv/bin/python -m pip install --no-build-isolation --no-deps .
	build/package-smoke-venv/bin/ebpf-tv --help >/dev/null
	build/package-smoke-venv/bin/ebpf-tv check --help >/dev/null
	build/package-smoke-venv/bin/ebpf-tv doctor --help >/dev/null
	build/package-smoke-venv/bin/ebpf-tv capabilities >/dev/null

test-smt-smoke:
	cmake -S . -B build
	cmake --build build --target ebpf_smt_inst_codegen_test smt_ebpf_equiv -j
	ctest --test-dir build --output-on-failure

test-corpus: test-smt-smoke
	ctest --test-dir build --output-on-failure -R ebpf_tv_real_app_corpus

$(Z3_RELEASE_ARCHIVE):
	mkdir -p $(Z3_RELEASE_DIR)
	curl -L --fail --silent --show-error -o $@ $(Z3_RELEASE_URL)
	echo "$(Z3_RELEASE_SHA256)  $@" | sha256sum -c -

$(Z3_RELEASE_ROOT): $(Z3_RELEASE_ARCHIVE)
	rm -rf $@
	unzip -q $(Z3_RELEASE_ARCHIVE) -d $(Z3_RELEASE_DIR)

test-smt-z3-release: $(Z3_RELEASE_ROOT)
	rm -rf build-z3-release
	cmake -S . -B build-z3-release \
	  -DZ3_INCLUDE_DIR="$(abspath $(Z3_RELEASE_ROOT))/include" \
	  -DZ3_LIBRARY="$(abspath $(Z3_RELEASE_ROOT))/bin/libz3.so"
	cmake --build build-z3-release --target ebpf_smt_inst_codegen_test smt_ebpf_equiv -j
	ctest --test-dir build-z3-release --output-on-failure
	build-z3-release/smt_ebpf_equiv --version | grep '"full_version": "Z3 $(Z3_RELEASE_VERSION).0"'

test-examples: test-example-smt-xdp

test-example-smt-xdp: test-smt-smoke
	scripts/run-smt-xdp-example.sh >/dev/null
