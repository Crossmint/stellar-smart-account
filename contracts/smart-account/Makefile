default: build

STELLAR ?= stellar
.PHONY: prototype
prototype:
	$(STELLAR) contract build --package smart-account
	cargo run --profile test --example listable_signers

all: test

test: build
	cargo test

build:
	stellar contract build
	@ls -l target/wasm32v1-none/release/*.wasm

fmt:
	cargo fmt --all

clean:
	cargo clean
