# The exact Envoy version the module is built for. It must equal the SDK
# tag in Cargo.toml (build.sh and smoke.sh fail otherwise).
ENVOY_VERSION := 1.37.0
export ENVOY_VERSION

.PHONY: build test smoke clean

build:
	./build.sh

test:
	./build.sh test

# Runs the module in a real Envoy $(ENVOY_VERSION) (ENVOY_BIN, or a
# downloaded release binary in .envoy/).
smoke: build
	./smoke.sh

clean:
	cargo clean
	rm -rf .envoy
