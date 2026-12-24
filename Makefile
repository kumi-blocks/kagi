
# Image URL to use all building/pushing image targets
REGISTRY ?= casbin
IMG ?= casdoor
IMG_TAG ?=$(shell git --no-pager log -1 --format="%ad" --date=format:"%Y%m%d")-$(shell git describe --tags --always --dirty --abbrev=6)
NAMESPACE ?= casdoor
APP ?= casdoor
HOST ?= test.com


# Get the currently used golang install path (in GOPATH/bin, unless GOBIN is set)
ifeq (,$(shell go env GOBIN))
GOBIN=$(shell go env GOPATH)/bin
else
GOBIN=$(shell go env GOBIN)
endif

# Setting SHELL to bash allows bash commands to be executed by recipes.
# This is a requirement for 'setup-envtest.sh' in the test target.
# Options are set to exit when a recipe line exits non-zero or a piped command fails.
SHELL = /usr/bin/env bash -o pipefail
.SHELLFLAGS = -ec

.PHONY: all
all: docker-build docker-push deploy

##@ General

# The help target prints out all targets with their descriptions organized
# beneath their categories. The categories are represented by '##@' and the
# target descriptions by '##'. The awk commands is responsible for reading the
# entire set of makefiles included in this invocation, looking for lines of the
# file as xyz: ## something, and then pretty-format the target and help. Then,
# if there's a line with ##@ something, that gets pretty-printed as a category.
# More info on the usage of ANSI control characters for terminal formatting:
# https://en.wikipedia.org/wiki/ANSI_escape_code#SGR_parameters
# More info on the awk command:
# http://linuxcommand.org/lc3_adv_awk.php

.PHONY: help
help: ## Display this help.
	@awk 'BEGIN {FS = ":.*##"; printf "\nUsage:\n  make \033[36m<target>\033[0m\n"} /^[a-zA-Z_0-9-]+:.*?##/ { printf "  \033[36m%-15s\033[0m %s\n", $$1, $$2 } /^##@/ { printf "\n\033[1m%s\033[0m\n", substr($$0, 5) } ' $(MAKEFILE_LIST)

##@ Development

.PHONY: fmt
fmt: ## Run go fmt against code.
	go fmt ./...

.PHONY: vet
vet: ## Run go vet against code.
	go vet ./...

.PHONY: ut
ut: ## UT test
	go test -v -cover -coverprofile=coverage.out ./...
	go tool cover -func=coverage.out

##@ Build

.PHONY: backend
backend: fmt vet ## Build backend binary.
	go build -o bin/manager main.go

.PHONY: backend-vendor
backend-vendor: vendor fmt vet ## Build backend binary with vendor.
	go build -mod=vendor -o bin/manager main.go

.PHONY: vendor
vendor: ## Update vendor.
	go mod vendor

.PHONY: run
run: fmt vet ## Run backend in local 
	go run ./main.go

.PHONY: docker-build
docker-build: ## Build docker image with the manager.
	docker build -t ${REGISTRY}/${IMG}:${IMG_TAG} .

.PHONY: docker-push
docker-push: ## Push docker image with the manager.
	docker push ${REGISTRY}/${IMG}:${IMG_TAG}

deps: ## Run dependencies for local development
	docker compose up -d db

lint-install: ## Install golangci-lint
	@# Keep the local golangci-lint version aligned with CI.
	GOTOOLCHAIN=go1.27.5 go install github.com/golangci/golangci-lint/v2/cmd/golangci-lint@v2.15.0

lint: ## Run golangci-lint
	@echo "---lint---"
	golangci-lint run ./...

##@ Kumi

GO_PACKAGES = $(shell go list -tags kumi ./... | grep -v /kagi/e2e)

.PHONY: check
check: ## Build and vet the fork with the kumi tag, the integration tests included.
	go build -tags kumi ./...
	go vet -tags kumi ./...
	go vet -tags 'integration kumi' ./...

.PHONY: test
test: ## Run the unit tests of every package but the e2e; they need no database.
	go test -tags kumi -count=1 $(GO_PACKAGES)

.PHONY: e2e
e2e: export DOCKER_HOST ?= $(shell docker context inspect --format '{{.Endpoints.docker.Host}}')
e2e: export KAGI_E2E_MAMORI_DIR ?= $(realpath $(PRODUCTS_DIR)/mamori)
e2e: export KAGI_E2E_KIROKU_DIR ?= $(realpath $(PRODUCTS_DIR)/kiroku)
e2e: ## Run the fork end to end on Postgres and Kafka in Testcontainers; needs Docker.
	go test -tags 'integration kumi' -count=1 -timeout 40m ./kagi/e2e/

INTEGRATION_PACKAGES = $(shell grep -rl --include='*_test.go' '^//go:build.*integration' . | grep -v -e /kagi/e2e/ -e /vendor/ | xargs -n1 dirname | sort -u)

.PHONY: test-integration
test-integration: export DOCKER_HOST ?= $(shell docker context inspect --format '{{.Endpoints.docker.Host}}')
test-integration: ## Run the integration tests outside the e2e (the Postgres adapters in Testcontainers, the key port on a Vault when KEYS_PROVIDER=vault); needs Docker.
	go test -tags 'integration kumi' -count=1 -timeout 15m $(INTEGRATION_PACKAGES)

##@ Deployment

.PHONY: deploy
deploy:  ## Deploy controller to the K8s cluster specified in ~/.kube/config.
	helm upgrade --install ${APP} manifests/casdoor --create-namespace --set ingress.enabled=true \
	--set "ingress.hosts[0].host=${HOST},ingress.hosts[0].paths[0].path=/,ingress.hosts[0].paths[0].pathType=ImplementationSpecific" \
	--set image.tag=${IMG_TAG} --set image.repository=${REGISTRY} --set image.name=${IMG} --version ${IMG_TAG} -n ${NAMESPACE}

.PHONY: dry-run
dry-run: ## Dry run for helm install
	helm upgrade --install ${APP} manifests/casdoor --set ingress.enabled=true \
	--set "ingress.hosts[0].host=${HOST},ingress.hosts[0].paths[0].path=/,ingress.hosts[0].paths[0].pathType=ImplementationSpecific" \
	--set image.tag=${IMG_TAG} --set image.repository=${REGISTRY} --set image.name=${IMG} --version ${IMG_TAG} -n ${NAMESPACE} --dry-run

.PHONY: undeploy
undeploy: ## Undeploy controller from the K8s cluster specified in ~/.kube/config. Call with ignore-not-found=true to ignore resource not found errors during deletion.
	helm delete ${APP} -n ${NAMESPACE}

##@ Contracts

PRODUCTS_DIR ?= ..
SCOPE_CONTRACTS := kura=$(PRODUCTS_DIR)/kura/api/openapi/kura.v1.yaml nagare=$(PRODUCTS_DIR)/nagare/api/openapi/nagare.v1.yaml kanri=$(PRODUCTS_DIR)/kanri/api/openapi/kanri.v1.yaml kiroku=$(PRODUCTS_DIR)/kiroku/api/openapi/kiroku.v1.yaml mamori=$(PRODUCTS_DIR)/mamori/api/openapi/mamori.v1.yaml
SCOPE_GEN := go run -tags kumi ./kagi/identity/adapters/catalog/gen

.PHONY: contracts
contracts: ## Generate the files of the scope catalog from the x-kumi-scopes block of the contracts of Kura, Nagare, Kanri, Kiroku and Mamori (ADR 32).
	$(SCOPE_GEN) $(SCOPE_CONTRACTS)

.PHONY: contracts-check
contracts-check: ## Fail when a file of the scope catalog differs from the contract it comes from.
	$(SCOPE_GEN) -check $(SCOPE_CONTRACTS)

# vuln fails when the code reaches a published vulnerability, and not when go.mod only names it. Where vuln.go.dev is
# blocked, VULN_DB is the address of a copy (file://...).
GOVULNCHECK_VERSION := v1.11.0
VULN_DB ?= https://vuln.go.dev
.PHONY: vuln
vuln: ## Look for published vulnerabilities the code reaches.
	GOWORK=off go run golang.org/x/vuln/cmd/govulncheck@$(GOVULNCHECK_VERSION) -db $(VULN_DB) -tags integration,kumi ./...

# secrets looks for a secret in the commits that are not in develop yet: after the push it is public.
GITLEAKS_VERSION := v8.30.1
.PHONY: secrets
secrets: ## Look for secrets in the commits out of develop.
	GOWORK=off go run github.com/zricethezav/gitleaks/v8@$(GITLEAKS_VERSION) git --no-banner --redact --log-opts origin/develop..HEAD .

# contract-gate refuses a change that breaks the contract of the remote develop, unless the commit that breaks it ends
# with "Api-Breaking: <reason>".
CONTRACT_GATE_VERSION := v0.0.0-20261224152335-6306220431c9
.PHONY: contract-gate
contract-gate:
	git fetch --quiet origin develop
	GOWORK=off go run github.com/kumi-blocks/tools/contract-gate@$(CONTRACT_GATE_VERSION) kagi/api/openapi/kagi.v1.yaml

# pre-push is the gate of develop: what the CI runs, plus the suites that need Docker, which the CI does not run.
# contracts-check reads the sibling checkouts of the products.
.PHONY: pre-push lint-version
pre-push: lint-version contract-gate check lint vuln secrets test contracts-check test-integration e2e ## Run everything a push to develop needs, the integration tests included; needs Docker.

# Another version of the linter passes here and fails in the CI. Keep this one equal to go-ci.yml of the tools repository.
GOLANGCI_LINT_VERSION := 2.15.0
lint-version:
	@v="$$(golangci-lint version --short)"; test "$$v" = "$(GOLANGCI_LINT_VERSION)" || { echo "golangci-lint is $$v and the CI uses $(GOLANGCI_LINT_VERSION): go install github.com/golangci/golangci-lint/v2/cmd/golangci-lint@v$(GOLANGCI_LINT_VERSION)"; exit 1; }
