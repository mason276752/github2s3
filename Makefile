# Build the wasm Worker, then deploy it with Terraform (deploy/terraform).
TF := terraform -chdir=deploy/terraform

.PHONY: build test e2e tf-init plan deploy destroy

build:
	cargo install -q worker-build
	worker-build --release

test:
	cargo test

e2e:
	tests/e2e/run.sh

tf-init:
	$(TF) init

plan: build
	$(TF) plan

deploy: build
	$(TF) apply

destroy:
	$(TF) destroy
