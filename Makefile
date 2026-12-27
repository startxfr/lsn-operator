# VERSION defines the project version for the bundle.
# Update this value when you upgrade the version of your project.
# To re-generate a bundle for another specific version without changing the standard setup, you can:
# - use the VERSION as arg of the bundle target (e.g make bundle VERSION=0.0.2)
# - use environment variables to overwrite this value (e.g export VERSION=0.0.2)
VERSION ?= 0.11.3

# CHANNELS define the bundle channels used in the bundle.
# Add a new line here if you would like to change its default config. (E.g CHANNELS = "candidate,fast,stable")
# To re-generate a bundle for other specific channels without changing the standard setup, you can:
# - use the CHANNELS as arg of the bundle target (e.g make bundle CHANNELS=candidate,fast,stable)
# - use environment variables to overwrite this value (e.g export CHANNELS="candidate,fast,stable")
# The catalog is rendered from an opm semver template with major channels (ADR-0009):
# candidate-v0 for 0.x, then stable-v1. The bundle annotation names the same channel.
CHANNELS ?= candidate-v0
ifneq ($(origin CHANNELS), undefined)
BUNDLE_CHANNELS := --channels=$(CHANNELS)
endif

# DEFAULT_CHANNEL defines the default channel used in the bundle.
# Add a new line here if you would like to change its default config. (E.g DEFAULT_CHANNEL = "stable")
# To re-generate a bundle for any other default channel without changing the default setup, you can:
# - use the DEFAULT_CHANNEL as arg of the bundle target (e.g make bundle DEFAULT_CHANNEL=stable)
# - use environment variables to overwrite this value (e.g export DEFAULT_CHANNEL="stable")
ifneq ($(origin DEFAULT_CHANNEL), undefined)
BUNDLE_DEFAULT_CHANNEL := --default-channel=$(DEFAULT_CHANNEL)
endif
BUNDLE_METADATA_OPTS ?= $(BUNDLE_CHANNELS) $(BUNDLE_DEFAULT_CHANNEL)

# IMAGE_TAG_BASE defines the docker.io namespace and part of the image name for remote images.
# This variable is used to construct full image tags for bundle and catalog images.
#
# For example, running 'make bundle-build bundle-push catalog-build catalog-push' will build and push both
# quay.io/startx_lsn/lsn-operator-bundle:$VERSION and quay.io/startx_lsn/lsn-operator-catalog:$VERSION.
IMAGE_TAG_BASE ?= quay.io/startx_lsn/lsn-operator

# BUNDLE_IMG defines the image:tag used for the bundle.
# You can use it as an arg. (E.g make bundle-build BUNDLE_IMG=<some-registry>/<project-name-bundle>:<tag>)
BUNDLE_IMG ?= $(IMAGE_TAG_BASE)-bundle:v$(VERSION)

# BUNDLE_GEN_FLAGS are the flags passed to the operator-sdk generate bundle command
BUNDLE_GEN_FLAGS ?= -q --overwrite --version $(VERSION) $(BUNDLE_METADATA_OPTS)

# USE_IMAGE_DIGESTS defines if images are resolved via tags or digests
# You can enable this value if you would like to use SHA Based Digests
# To enable set flag to true
USE_IMAGE_DIGESTS ?= false
ifeq ($(USE_IMAGE_DIGESTS), true)
	BUNDLE_GEN_FLAGS += --use-image-digests
endif

# Set the Operator SDK version to use. By default, what is installed on the system is used.
# This is useful for CI or a project to utilize a specific version of the operator-sdk toolkit.
OPERATOR_SDK_VERSION ?= v1.41.1
# Image URL to use all building/pushing image targets
IMG ?= $(IMAGE_TAG_BASE):v$(VERSION)
# The manifests name the operator image controller:latest (config/manager, the base CSV).
# SET_IMG replaces it with IMG in a rendered stream, so that no tracked file is edited.
SET_IMG = sed 's|controller:latest|$(IMG)|g'

# Get the currently used golang install path (in GOPATH/bin, unless GOBIN is set)
# The Go command. make defines no GO: a recipe that said $(GO) ran "run ./hack/..." in CI, where the variable is not set in the
# environment. The environment, or the command line, can still name another Go.
GO ?= go

ifeq (,$(shell $(GO) env GOBIN))
GOBIN=$(shell $(GO) env GOPATH)/bin
else
GOBIN=$(shell $(GO) env GOBIN)
endif

# CONTAINER_TOOL defines the container tool to be used for building images.
# Be aware that the target commands are only tested with Docker which is
# scaffolded by default. However, you might want to replace it to use other
# tools. (i.e. podman)
CONTAINER_TOOL ?= docker

# Setting SHELL to bash allows bash commands to be executed by recipes.
# Options are set to exit when a recipe line exits non-zero or a piped command fails.
SHELL = /usr/bin/env bash -o pipefail
.SHELLFLAGS = -ec

.PHONY: all
all: build

##@ General

# The help target prints out all targets with their descriptions organized
# beneath their categories. The categories are represented by '##@' and the
# target descriptions by '##'. The awk command is responsible for reading the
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

.PHONY: manifests
manifests: controller-gen ## Generate WebhookConfiguration, ClusterRoles (manager and tenant) and CustomResourceDefinition objects.
	$(CONTROLLER_GEN) rbac:roleName=manager-role crd webhook paths="./..." output:crd:artifacts:config=config/crd/bases \
		output:rbac:dir=$(LOCALBIN)/rbac
	$(GO) run ./hack/split-rbac $(LOCALBIN)/rbac/role.yaml config/rbac

.PHONY: generate
generate: controller-gen ## Generate code containing DeepCopy, DeepCopyInto, and DeepCopyObject method implementations.
	$(CONTROLLER_GEN) object:headerFile="hack/boilerplate.go.txt" paths="./..."

.PHONY: fmt
fmt: ## Run go fmt against code.
	go fmt ./...

.PHONY: vet
vet: ## Run go vet against code.
	go vet ./...

# The tool builds of the local targets add lines to go.sum: run this after them, right
# before staging a change of go.mod or go.sum. It leaves the tidied files in place.
.PHONY: tidy-check
tidy-check: ## Fail when go mod tidy changes go.mod or go.sum.
	go mod tidy
	git diff --exit-code go.mod go.sum

# The local checks before a commit, in the order of CI: tidy-check last, after the builds.
.PHONY: check
check: test lint check-api-text check-api-docs check-e2e-fixtures tidy-check ## Run the unit tests, the linter, the API text and API reference checks, the check of the e2e fixture images and the tidy check.

.PHONY: test
test: manifests generate fmt vet setup-envtest ## Run tests.
	KUBEBUILDER_ASSETS="$(shell $(ENVTEST) use $(ENVTEST_K8S_VERSION) --bin-dir $(LOCALBIN) -p path)" go test $$(go list ./... | grep -v /e2e) -coverprofile cover.out

# e2e tests run on a kind cluster of their own: KIND_CLUSTER (default "lsn-operator-e2e",
# as in CI), created with KIND_NODE_IMAGE if it does not exist. They deploy the operator and
# end with "make undeploy", which removes the CRDs and every lasuite object: never point
# them at the shared "lsn" cluster of lsn-startx-context environments/kind. The node image
# is read from the versions file of that environment, so both use the same pinned image.
# The tests use a kubeconfig of their own (bin/e2e.kubeconfig), never the current kubectl
# context: kind writes the cluster there, never in ~/.kube/config, and test-e2e sets KUBECONFIG
# to it whatever the environment says. The files of test/e2e build only with the tag e2e and
# start only with LSN_E2E=1, both set by test-e2e alone, so "go test ./..." never runs them
# (a run of them on the default context of a machine deleted the lasuite CRDs of a shared lab
# cluster on 2026-12-22; test/utils/kindguard.go has every guard). The cluster is kept;
# "make cleanup-test-e2e" removes it.
KIND_CLUSTER ?= lsn-operator-e2e
KIND_VERSIONS_FILE ?= ../lsn-startx-context/environments/kind/versions.yaml
KIND_NODE_IMAGE ?= $(shell yq -r .cluster.nodeImage $(KIND_VERSIONS_FILE) 2>/dev/null)
# An absolute path in bin/ of this checkout, expanded here: LOCALBIN is defined further down, and a := of it gave
# /e2e.kubeconfig in CI. Taken neither from the environment nor from the command line (override).
override E2E_KUBECONFIG := $(CURDIR)/bin/e2e.kubeconfig

# check-e2e-kubeconfig refuses, before kind or the tests run, a kubeconfig path that is not a file in bin/ of this
# checkout: an empty or root-level path, or one with a .. that climbs out of bin/.
define check-e2e-kubeconfig
	@case "$(E2E_KUBECONFIG)" in *..*) echo "E2E_KUBECONFIG '$(E2E_KUBECONFIG)' has a ..: refused."; exit 1 ;; \
		"$(CURDIR)"/bin/?*) ;; \
		*) echo "E2E_KUBECONFIG is '$(E2E_KUBECONFIG)', not a file in $(CURDIR)/bin: refused."; exit 1 ;; \
	esac
endef

.PHONY: setup-test-e2e
setup-test-e2e: ## Set up a Kind cluster for e2e tests if it does not exist
	$(check-e2e-kubeconfig)
	@test -n "$(KIND_NODE_IMAGE)" || { \
		echo "KIND_NODE_IMAGE is empty: set it, or KIND_VERSIONS_FILE (needs yq)."; \
		exit 1; \
	}
	@command -v $(KIND) >/dev/null 2>&1 || { \
		echo "Kind is not installed. Please install Kind manually."; \
		exit 1; \
	}
	@mkdir -p "$(dir $(E2E_KUBECONFIG))"
	@case "$$($(KIND) get clusters)" in \
		*"$(KIND_CLUSTER)"*) \
			echo "Kind cluster '$(KIND_CLUSTER)' already exists. Skipping creation." ;; \
		*) \
			echo "Creating Kind cluster '$(KIND_CLUSTER)'..."; \
			$(KIND) create cluster --name $(KIND_CLUSTER) --image $(KIND_NODE_IMAGE) --kubeconfig $(E2E_KUBECONFIG) ;; \
	esac
	$(KIND) get kubeconfig --name $(KIND_CLUSTER) > $(E2E_KUBECONFIG)

# E2E_FOCUS runs only the e2e containers whose description matches the regular expression,
# such as "Docs on kind", and E2E_SKIP leaves out those that match: CI runs one job per
# Ordered container, and one job for the containers that no other job names.
E2E_FOCUS ?=
E2E_SKIP ?=

# What test-e2e (and the "make deploy" of its BeforeSuite) regenerates first. CI sets both to
# empty: the lint and test workflows already generate, format and vet the code and check that the
# generated files are committed, so the e2e jobs only run what is in the checkout.
# E2E_IMAGE, in the environment, names an operator image already in the container engine: the
# suite then skips "make docker-build" (CI builds it once and loads it into every job).
E2E_PREPARE ?= manifests generate fmt vet
DEPLOY_PREPARE ?= manifests

.PHONY: test-e2e
test-e2e: setup-test-e2e $(E2E_PREPARE) ## Run the e2e tests on Kind: build and deploy the operator, then test the API and the reconciliation (E2E_FOCUS selects containers).
	$(check-e2e-kubeconfig)
	LSN_E2E=1 KUBECONFIG=$(E2E_KUBECONFIG) KIND_CLUSTER=$(KIND_CLUSTER) go test -tags e2e ./test/e2e/ -timeout 45m -v -ginkgo.v \
		$(if $(E2E_FOCUS),-ginkgo.focus='$(E2E_FOCUS)') $(if $(E2E_SKIP),-ginkgo.skip='$(E2E_SKIP)')

.PHONY: test-olm-upgrade
test-olm-upgrade: opm operator-sdk ## Install the newest published release through OLM on a kind cluster of its own, then upgrade it to this tree (needs docker, skopeo and yq).
	KIND=$(KIND) KIND_VERSIONS_FILE=$(KIND_VERSIONS_FILE) hack/olm-upgrade-test.sh

.PHONY: cleanup-test-e2e
cleanup-test-e2e: ## Tear down the Kind cluster used for e2e tests
	@$(KIND) delete cluster --name $(KIND_CLUSTER)

# Size budget of each generated CRD, in bytes of YAML (ADR-0012): it keeps client-side
# apply, the OLM bundle ConfigMap and etcd well within their limits.
CRD_SIZE_BUDGET ?= 262144

.PHONY: check-crd-size
check-crd-size: manifests ## Fail when a generated CRD exceeds CRD_SIZE_BUDGET bytes.
	@status=0; for f in config/crd/bases/*.yaml; do \
		size=$$(wc -c < "$$f"); \
		if [ "$$size" -gt $(CRD_SIZE_BUDGET) ]; then \
			echo "FAIL $$f: $$size bytes > $(CRD_SIZE_BUDGET)"; status=1; \
		else \
			echo "ok   $$f: $$size bytes"; \
		fi; \
	done; exit $$status

# API reference of the six kinds, generated from the Go types (docs/reference/api.md) with
# the pinned crd-ref-docs. The perl line escapes the "<" of placeholders such as <app>, so
# that Markdown does not read them as HTML tags. The Tests workflow fails when the committed
# file is out of date.
CRD_DOCS_OUT ?= docs/reference/api.md

.PHONY: crd-docs
crd-docs: crd-ref-docs ## Generate the API reference docs/reference/api.md from api/v1alpha1.
	@mkdir -p $(dir $(CRD_DOCS_OUT))
	$(CRD_REF_DOCS) --source-path=./api/v1alpha1 \
		--config=hack/crd-ref-docs.yaml --renderer=markdown --log-level=ERROR \
		--output-path=$(LOCALBIN)/crd-ref-docs.md
	{ echo '<!-- Generated by make crd-docs from api/v1alpha1. Do not edit by hand. -->'; echo; \
	  perl -pe 's/<(?!br \/>)/\\</g' $(LOCALBIN)/crd-ref-docs.md; } > $(CRD_DOCS_OUT)

# The Tests workflow runs "make crd-docs" and fails on a diff: this does the same without touching the committed file (a generated copy is compared).
.PHONY: check-api-docs
check-api-docs: ## Fail when docs/reference/api.md is not what make crd-docs generates.
	@$(MAKE) --no-print-directory crd-docs CRD_DOCS_OUT=$(LOCALBIN)/api-docs-check.md >/dev/null
	@diff -u docs/reference/api.md $(LOCALBIN)/api-docs-check.md >/dev/null || \
		{ echo "FAIL docs/reference/api.md is out of date: run make crd-docs and commit it"; exit 1; }
	@echo "ok   docs/reference/api.md matches the Go types"

.PHONY: lint
lint: golangci-lint ## Run golangci-lint linter
	$(GOLANGCI_LINT) run

.PHONY: lint-fix
lint-fix: golangci-lint ## Run golangci-lint linter and perform fixes
	$(GOLANGCI_LINT) run --fix

.PHONY: lint-config
lint-config: golangci-lint ## Verify golangci-lint linter configuration
	$(GOLANGCI_LINT) config verify

##@ Build

.PHONY: build
build: manifests generate fmt vet ## Build manager binary.
	go build -o bin/manager cmd/main.go

.PHONY: run
run: manifests generate fmt vet ## Run a controller from your host.
	go run ./cmd/main.go

# If you wish to build the manager image targeting other platforms you can use the --platform flag.
# (i.e. docker build --platform linux/arm64). However, you must enable docker buildKit for it.
# More info: https://docs.docker.com/develop/develop-images/build_enhancements/
.PHONY: docker-build
docker-build: ## Build docker image with the manager.
	$(CONTAINER_TOOL) build --build-arg VERSION=$(VERSION) -t ${IMG} .

.PHONY: docker-push
docker-push: ## Push docker image with the manager.
	$(CONTAINER_TOOL) push ${IMG}

# PLATFORMS defines the target platforms for the manager image be built to provide support to multiple
# architectures. (i.e. make docker-buildx IMG=myregistry/mypoperator:0.0.1). To use this option you need to:
# - be able to use docker buildx. More info: https://docs.docker.com/build/buildx/
# - have enabled BuildKit. More info: https://docs.docker.com/develop/develop-images/build_enhancements/
# - be able to push the image to your registry (i.e. if you do not set a valid value via IMG=<myregistry/image:<tag>> then the export will fail)
# To adequately provide solutions that are compatible with multiple platforms, you should consider using this option.
# STARTX images are built for linux/amd64 only (WP-0006, v0.2).
PLATFORMS ?= linux/amd64
.PHONY: docker-buildx
docker-buildx: ## Build and push docker image for the manager for cross-platform support
	# copy existing Dockerfile and insert --platform=${BUILDPLATFORM} into Dockerfile.cross, and preserve the original Dockerfile
	sed -e '1 s/\(^FROM\)/FROM --platform=\$$\{BUILDPLATFORM\}/; t' -e ' 1,// s//FROM --platform=\$$\{BUILDPLATFORM\}/' Dockerfile > Dockerfile.cross
	- $(CONTAINER_TOOL) buildx create --name lsn-operator-builder
	$(CONTAINER_TOOL) buildx use lsn-operator-builder
	- $(CONTAINER_TOOL) buildx build --push --platform=$(PLATFORMS) --tag ${IMG} -f Dockerfile.cross .
	- $(CONTAINER_TOOL) buildx rm lsn-operator-builder
	rm Dockerfile.cross

.PHONY: build-installer
build-installer: manifests generate kustomize ## Generate a consolidated YAML with CRDs and deployment.
	mkdir -p dist
	$(KUSTOMIZE) build config/default | $(SET_IMG) > dist/install.yaml

##@ Deployment

ifndef ignore-not-found
  ignore-not-found = false
endif

.PHONY: install
install: manifests kustomize ## Install CRDs into the K8s cluster specified in ~/.kube/config.
	$(KUSTOMIZE) build config/crd | $(KUBECTL) apply --server-side -f -

.PHONY: uninstall
uninstall: manifests kustomize ## Uninstall CRDs from the K8s cluster specified in ~/.kube/config. Call with ignore-not-found=true to ignore resource not found errors during deletion.
	$(KUSTOMIZE) build config/crd | $(KUBECTL) delete --ignore-not-found=$(ignore-not-found) -f -

.PHONY: deploy
deploy: $(DEPLOY_PREPARE) kustomize ## Deploy controller to the K8s cluster specified in ~/.kube/config.
	$(KUSTOMIZE) build config/default | $(SET_IMG) | $(KUBECTL) apply --server-side -f -

.PHONY: undeploy
undeploy: kustomize ## Undeploy controller from the K8s cluster specified in ~/.kube/config. Call with ignore-not-found=true to ignore resource not found errors during deletion.
	$(KUSTOMIZE) build config/default | $(KUBECTL) delete --ignore-not-found=$(ignore-not-found) -f -

##@ Dependencies

## Location to install dependencies to
LOCALBIN ?= $(shell pwd)/bin
$(LOCALBIN):
	mkdir -p $(LOCALBIN)

## Tool Binaries
KUBECTL ?= kubectl
KIND ?= kind
YQ ?= yq
KUSTOMIZE ?= $(LOCALBIN)/kustomize
CONTROLLER_GEN ?= $(LOCALBIN)/controller-gen
ENVTEST ?= $(LOCALBIN)/setup-envtest
GOLANGCI_LINT = $(LOCALBIN)/golangci-lint
CRD_REF_DOCS ?= $(LOCALBIN)/crd-ref-docs

## Tool Versions
KUSTOMIZE_VERSION ?= v5.6.0
CONTROLLER_TOOLS_VERSION ?= v0.23.0
#ENVTEST_VERSION is the version of controller-runtime release branch to fetch the envtest setup script (i.e. release-0.20)
ENVTEST_VERSION ?= $(shell go list -m -f "{{ .Version }}" sigs.k8s.io/controller-runtime | awk -F'[v.]' '{printf "release-%d.%d", $$2, $$3}')
#ENVTEST_K8S_VERSION is the version of Kubernetes to use for setting up ENVTEST binaries (i.e. 1.31)
ENVTEST_K8S_VERSION ?= $(shell go list -m -f "{{ .Version }}" k8s.io/api | awk -F'[v.]' '{printf "1.%d", $$3}')
GOLANGCI_LINT_VERSION ?= v2.15.0
CRD_REF_DOCS_VERSION ?= v0.3.0

.PHONY: kustomize
kustomize: $(KUSTOMIZE) ## Download kustomize locally if necessary.
$(KUSTOMIZE): $(LOCALBIN)
	$(call go-install-tool,$(KUSTOMIZE),sigs.k8s.io/kustomize/kustomize/v5,$(KUSTOMIZE_VERSION))

.PHONY: controller-gen
controller-gen: $(CONTROLLER_GEN) ## Download controller-gen locally if necessary.
$(CONTROLLER_GEN): $(LOCALBIN)
	$(call go-install-tool,$(CONTROLLER_GEN),sigs.k8s.io/controller-tools/cmd/controller-gen,$(CONTROLLER_TOOLS_VERSION))

.PHONY: setup-envtest
setup-envtest: envtest ## Download the binaries required for ENVTEST in the local bin directory.
	@echo "Setting up envtest binaries for Kubernetes version $(ENVTEST_K8S_VERSION)..."
	@$(ENVTEST) use $(ENVTEST_K8S_VERSION) --bin-dir $(LOCALBIN) -p path || { \
		echo "Error: Failed to set up envtest binaries for version $(ENVTEST_K8S_VERSION)."; \
		exit 1; \
	}

.PHONY: envtest
envtest: $(ENVTEST) ## Download setup-envtest locally if necessary.
$(ENVTEST): $(LOCALBIN)
	$(call go-install-tool,$(ENVTEST),sigs.k8s.io/controller-runtime/tools/setup-envtest,$(ENVTEST_VERSION))

.PHONY: golangci-lint
golangci-lint: $(GOLANGCI_LINT) ## Download golangci-lint locally if necessary.
$(GOLANGCI_LINT): $(LOCALBIN)
	$(call go-install-tool,$(GOLANGCI_LINT),github.com/golangci/golangci-lint/v2/cmd/golangci-lint,$(GOLANGCI_LINT_VERSION))

.PHONY: crd-ref-docs
crd-ref-docs: $(CRD_REF_DOCS) ## Download crd-ref-docs locally if necessary.
$(CRD_REF_DOCS): $(LOCALBIN)
	$(call go-install-tool,$(CRD_REF_DOCS),github.com/elastic/crd-ref-docs,$(CRD_REF_DOCS_VERSION))

# go-install-tool will 'go install' any package with custom target and name of binary, if it doesn't exist
# $1 - target path with name of binary
# $2 - package url which can be installed
# $3 - specific version of package
define go-install-tool
@[ -f "$(1)-$(3)" ] || { \
set -e; \
package=$(2)@$(3) ;\
echo "Downloading $${package}" ;\
rm -f $(1) || true ;\
GOBIN=$(LOCALBIN) go install $${package} ;\
mv $(1) $(1)-$(3) ;\
} ;\
ln -sf $(1)-$(3) $(1)
endef

# verify-download checks a downloaded file against hack/tool-checksums.txt (lsn-security O3):
# $(1) is the file, $(2) the name of its line there. A missing line or a wrong hash stops the
# build; the file keeps its .part name and is never used.
SHA256SUM ?= $(shell command -v sha256sum >/dev/null 2>&1 && echo sha256sum || echo shasum -a 256)
define verify-download
want=$$(awk -v n="$(2)" '$$2 == n { print $$1 }' hack/tool-checksums.txt) ;\
{ test -n "$$want" && echo "$$want  $(1)" | $(SHA256SUM) -c - ; } || { echo "no matching SHA-256 for $(2) in hack/tool-checksums.txt" >&2 ; exit 1 ; }
endef

.PHONY: operator-sdk
OPERATOR_SDK ?= $(LOCALBIN)/operator-sdk
operator-sdk: ## Download operator-sdk locally if necessary.
ifeq (,$(wildcard $(OPERATOR_SDK)))
ifeq (, $(shell which operator-sdk 2>/dev/null))
	@{ \
	set -e ;\
	mkdir -p $(dir $(OPERATOR_SDK)) ;\
	OS=$(shell go env GOOS) && ARCH=$(shell go env GOARCH) && \
	curl -sSfLo $(OPERATOR_SDK).part https://github.com/operator-framework/operator-sdk/releases/download/$(OPERATOR_SDK_VERSION)/operator-sdk_$${OS}_$${ARCH} ;\
	$(call verify-download,$(OPERATOR_SDK).part,operator-sdk_$(OPERATOR_SDK_VERSION)_$${OS}_$${ARCH}) ;\
	chmod +x $(OPERATOR_SDK).part && mv $(OPERATOR_SDK).part $(OPERATOR_SDK) ;\
	}
else
OPERATOR_SDK = $(shell which operator-sdk)
endif
endif

.PHONY: bundle
bundle: manifests kustomize operator-sdk ## Generate bundle manifests and metadata, then validate generated files.
	$(OPERATOR_SDK) generate kustomize manifests -q
	$(KUSTOMIZE) build config/manifests | $(SET_IMG) | $(OPERATOR_SDK) generate bundle $(BUNDLE_GEN_FLAGS)
	@# generate bundle lists the RELATED_IMAGE_* images of the manager, pinned by digest, but
	@# not the manager image, which is IMG (a tag, or a digest at release): add it first.
	$(YQ) -i '.spec.relatedImages = [{"name": "manager", "image": "$(IMG)"}] + ((.spec.relatedImages // []) | map(select(.name != "manager")))' \
		bundle/manifests/lsn-operator.clusterserviceversion.yaml
	$(OPERATOR_SDK) bundle validate ./bundle
	$(MAKE) check-api-text

# User-facing API text (CRD descriptions, validation messages, print columns, the CSV)
# explains the behaviour itself and never cites a decision record (user rule, 2026-12-08).
# ADR references stay in docs/ and in Go comments that do not become descriptions.
API_TEXT_PATHS ?= config/crd/bases config/manifests/bases $(wildcard bundle/manifests)

.PHONY: check-e2e-fixtures
check-e2e-fixtures: ## Fail when a Docker Hub image comes back in the tests, the workflows or hack/, or a mirror reference is not the one of the list (tag and digest).
	hack/check-e2e-fixtures.sh
	hack/check-e2e-fixtures-test.sh

.PHONY: check-chart-scalars
check-chart-scalars: ## Test hack/chart-scalars-fuzz.py, which finds the values of a Helm chart that are written as raw YAML (needs helm and PyYAML, skips without).
	hack/chart-scalars-fuzz-test.sh

.PHONY: check-grist-settings
check-grist-settings: ## Test hack/grist-settings.py, which lists the settings variables that the Grist fork reads and fails on one that hack/grist-settings.tsv does not classify (offline).
	hack/grist-settings-test.sh

.PHONY: check-grist-settings-fork
check-grist-settings-fork: ## Fetch the Grist fork at the commit of hack/grist-settings.tsv (public, no token) and fail when a variable is not classified; it fails when the fetch fails.
	hack/grist-settings-check.sh

.PHONY: grist-db-tls-test
grist-db-tls-test: ## MANUAL, not in CI: the helper of the Grist fork and pg 8.6.0 against a PostgreSQL with a test CA (podman, openssl, network). Usage: make grist-db-tls-test FORK=<clone of lsn-grist-core> [COMMIT=<sha>]
	@test -n "$(FORK)" || { echo "usage: make grist-db-tls-test FORK=<clone of lsn-grist-core> [COMMIT=<sha>]"; exit 2; }
	hack/grist-db-tls-test.sh "$(FORK)" $(COMMIT)

.PHONY: check-api-text
check-api-text: ## Fail when a CRD or the CSV cites an ADR.
	@if grep -rnE 'ADR-[0-9]' $(API_TEXT_PATHS); then \
		echo "API text must not cite ADRs: explain the behaviour in the Go doc comment instead"; exit 1; \
	fi
	@# The description of a role becomes an annotation of the bundle: it is API text too (comments of the files are not).
	@if grep -nE '^[[:space:]]*description:.*ADR-[0-9]' config/rbac/*.yaml; then \
		echo "The description of a role must not cite an ADR"; exit 1; \
	fi

# The release bundle names every image by digest (WP-0012 F-REL-1): a tag can be moved, a digest
# cannot, and oc-mirror needs digests. The release workflow builds the bundle with IMG set to the
# pushed manager image by digest, then runs this check. A development bundle (CI, kind) keeps tags.
CSV ?= bundle/manifests/lsn-operator.clusterserviceversion.yaml
CSV_IMAGES = [.metadata.annotations.containerImage, (.spec.install.spec.deployments[].spec.template.spec | ((.containers // [])[], (.initContainers // [])[]) | .image), (.spec.relatedImages // [])[].image] | .[] | select(. != null)

.PHONY: check-bundle-digests
check-bundle-digests: ## Fail when the CSV names an image by a tag (the Deployment, relatedImages, containerImage).
	@images="$$($(YQ) -r '$(CSV_IMAGES)' $(CSV))" || exit 1; \
	test -n "$$images" || { echo "no image found in $(CSV)"; exit 1; }; \
	if printf '%s\n' "$$images" | grep -v '@sha256:'; then \
		echo "the CSV names the images above by tag: a release bundle names them by digest"; exit 1; \
	fi; \
	echo "the CSV names every image by digest"

# The trusted root of Sigstore that the operator embeds, to verify the signature of the suite releases. Run it
# at every release, review the diff, commit it: a test fails when it is older than six months.
.PHONY: refresh-trusted-root
refresh-trusted-root: ## Download the Sigstore trusted root that the operator embeds.
	$(GO) run ./hack/refresh-trusted-root internal/release/trustedroot

# Reads a suite release from the registry and verifies its signature, with the code of the operator.
# make verify-release VERSION_REF=2027.1.0-alpha.12   (VERIFY_FLAGS=-identity=... for another signer)
VERSION_REF ?=
.PHONY: verify-release
verify-release: ## Verify the signature of a published suite release (VERSION_REF=2027.1.0-alpha.12).
	@test -n "$(VERSION_REF)" || { echo "set VERSION_REF to a release, such as 2027.1.0-alpha.12"; exit 1; }
	$(GO) run ./hack/verify-release $(VERIFY_FLAGS) $(VERSION_REF)

.PHONY: bundle-build
bundle-build: ## Build the bundle image.
	$(CONTAINER_TOOL) build -f bundle.Dockerfile -t $(BUNDLE_IMG) .

.PHONY: bundle-push
bundle-push: ## Push the bundle image.
	$(MAKE) docker-push IMG=$(BUNDLE_IMG)

.PHONY: opm
OPM_VERSION ?= v1.74.0
OPM = $(LOCALBIN)/opm
opm: ## Download opm locally if necessary.
ifeq (,$(wildcard $(OPM)))
ifeq (,$(shell which opm 2>/dev/null))
	@{ \
	set -e ;\
	mkdir -p $(dir $(OPM)) ;\
	OS=$(shell go env GOOS) && ARCH=$(shell go env GOARCH) && \
	curl -sSfLo $(OPM).part https://github.com/operator-framework/operator-registry/releases/download/$(OPM_VERSION)/$${OS}-$${ARCH}-opm ;\
	$(call verify-download,$(OPM).part,opm_$(OPM_VERSION)_$${OS}_$${ARCH}) ;\
	chmod +x $(OPM).part && mv $(OPM).part $(OPM) ;\
	}
else
OPM = $(shell which opm)
endif
endif

# The file-based catalog is rendered from an opm semver template (ADR-0009, WP-0006) into
# dist/catalog (ignored by git). The bundle images it lists must be pullable; set
# OPM_RENDER_FLAGS=--use-http for a local plain-HTTP registry.
CATALOG_TEMPLATE ?= catalog/semver-template.yaml
OPM_RENDER_FLAGS ?=
# The image that serves the catalog, on the same release as OPM_VERSION.
OPM_BASE_IMG ?= quay.io/operator-framework/opm:$(OPM_VERSION)

# The image tag given to the resulting catalog image (e.g. make catalog-build CATALOG_IMG=example.com/operator-catalog:v0.2.0).
CATALOG_IMG ?= $(IMAGE_TAG_BASE)-catalog:v$(VERSION)

.PHONY: catalog-render
catalog-render: opm ## Render the file-based catalog from CATALOG_TEMPLATE into dist/catalog, then validate it.
	rm -rf dist/catalog
	mkdir -p dist/catalog/lsn-operator
	$(OPM) alpha render-template semver $(OPM_RENDER_FLAGS) -o yaml $(CATALOG_TEMPLATE) > dist/catalog/lsn-operator/catalog.yaml
	$(OPM) validate dist/catalog
	chmod -R a+rX dist/catalog

.PHONY: catalog-validate
catalog-validate: ## Render and validate a catalog with the single bundle BUNDLE_IMG (CI, local registry).
	mkdir -p dist
	printf 'Schema: olm.semver\nGenerateMajorChannels: true\nGenerateMinorChannels: false\nCandidate:\n  Bundles:\n  - Image: %s\n' '$(BUNDLE_IMG)' > dist/semver-check.yaml
	$(MAKE) catalog-render CATALOG_TEMPLATE=dist/semver-check.yaml

.PHONY: catalog-build
catalog-build: catalog-render ## Build the catalog image from the rendered catalog.
	rm -f dist/catalog.Dockerfile
	$(OPM) generate dockerfile dist/catalog -b $(OPM_BASE_IMG) -i $(OPM_BASE_IMG)
	$(CONTAINER_TOOL) build -f dist/catalog.Dockerfile -t $(CATALOG_IMG) dist

# Push the catalog image.
.PHONY: catalog-push
catalog-push: ## Push a catalog image.
	$(MAKE) docker-push IMG=$(CATALOG_IMG)

##@ Release

# The changelog is generated by git-cliff from the Conventional Commits (cliff.toml, WP-0006).
GIT_CLIFF_VERSION ?= 2.14.2
GIT_CLIFF ?= $(LOCALBIN)/git-cliff
GIT_CLIFF_ARCHIVE = git-cliff-$(GIT_CLIFF_VERSION)-x86_64-unknown-linux-gnu.tar.gz

.PHONY: git-cliff
git-cliff: $(GIT_CLIFF) ## Download git-cliff locally if necessary (linux x86_64), checking its SHA-512.
$(GIT_CLIFF): | $(LOCALBIN)
	cd $(LOCALBIN) && curl -sSfLO https://github.com/orhun/git-cliff/releases/download/v$(GIT_CLIFF_VERSION)/$(GIT_CLIFF_ARCHIVE)
	cd $(LOCALBIN) && curl -sSfLO https://github.com/orhun/git-cliff/releases/download/v$(GIT_CLIFF_VERSION)/$(GIT_CLIFF_ARCHIVE).sha512
	cd $(LOCALBIN) && sha512sum -c $(GIT_CLIFF_ARCHIVE).sha512
	tar -xzOf $(LOCALBIN)/$(GIT_CLIFF_ARCHIVE) git-cliff-$(GIT_CLIFF_VERSION)/git-cliff > $(GIT_CLIFF)
	chmod +x $(GIT_CLIFF)
	rm -f $(LOCALBIN)/$(GIT_CLIFF_ARCHIVE) $(LOCALBIN)/$(GIT_CLIFF_ARCHIVE).sha512

.PHONY: changelog
# changelog adds the section of v$(VERSION) on top of CHANGELOG.md and never rewrites the
# released sections, so their hand-written notes stay as published; a correction of a
# released section goes in the notes of the new one. Release candidates are folded
# (ignore_tags in cliff.toml): the new section holds the commits of the earlier release
# candidates of its version, so their sections are removed, for a final as for a later rc.
# The range starts at the last tag that is not a release candidate: --unreleased would stop
# at an earlier rc tag despite ignore_tags. Copy the hand-written notes of the removed
# sections into the new one first if they still hold, then write its opening note by hand
# after this target.
CHANGELOG_BASE = $(firstword $(subst -, ,$(VERSION)))
CHANGELOG_FROM = $(shell git describe --tags --abbrev=0 --exclude '*-rc.*')
changelog: git-cliff ## Add the section of the release v$(VERSION) to CHANGELOG.md (release-prep commit).
	@! grep -q '^## \[$(VERSION)\]' CHANGELOG.md || { echo "CHANGELOG.md already has a section $(VERSION)"; exit 1; }
	$(GIT_CLIFF) $(CHANGELOG_FROM)..HEAD --tag v$(VERSION) --prepend CHANGELOG.md
	awk -v rc='## [$(CHANGELOG_BASE)-rc.' -v keep='## [$(VERSION)]' \
		'/^## \[/ { skip = index($$0, rc) == 1 && index($$0, keep) != 1 } !skip' CHANGELOG.md > CHANGELOG.md.tmp
	mv CHANGELOG.md.tmp CHANGELOG.md
