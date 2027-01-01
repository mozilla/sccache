.PHONY: help clean $(addprefix test-,$(BACKENDS)) $(addprefix clean-,$(BACKENDS)) test-backends

export UID := $(shell id -u)
export GID := $(shell id -g)

# Rootless podman maps the container's UID to a subuid on the host, so files
# written into bind mounts come back owned by that subuid rather than by us.
# keep-id makes the mapping an identity for our own UID. Docker needs neither.
IS_PODMAN := $(shell docker --version 2>/dev/null | grep -qi podman && echo 1)
ifdef IS_PODMAN
# Compose services run as $(UID) in-container; keep-id maps that to the same
# host UID. The root-running build containers below need no mapping, because
# rootless podman already maps container root to us -- and so must not chown.
export COMPOSE_USERNS_MODE := keep-id
CHOWN_BACK := true
else
CHOWN_BACK := chown -R $(UID):$(GID)
endif

PROJECT_ROOT := $(shell git rev-parse --show-toplevel)
SCCACHE_BIN := $(PROJECT_ROOT)/target/debug/sccache

# Coverage support via WITH_COVERAGE=1
COVERAGE_DIR := $(PROJECT_ROOT)/target/integration-coverage

ifdef WITH_COVERAGE
export WITH_COVERAGE
SCCACHE_BIN := $(PROJECT_ROOT)/target/coverage/debug/sccache
BUILD_TARGET_DIR := --target-dir target/coverage
# Container paths (docker-compose will receive these)
export SCCACHE_PATH := /sccache/target/coverage/debug/sccache
export LLVM_PROFILE_FILE := /coverage/profraw/%p-%m.profraw
else
# Default container path
export SCCACHE_PATH := /sccache/target/debug/sccache
endif

# CI grouping helpers (GitHub Actions folding)
ifdef CI
group = @echo '::group::$(1)'
endgroup = @echo '::endgroup::'
else
group =
endgroup =
endif

BACKENDS := redis redis-deprecated redis-sentinel memcached memcached-deprecated s3 azblob webdav basedirs multilevel multilevel-chain
TOOLS := gcc clang cmake cmake-modules cmake-modules-v4 autotools coverage zstd file-prefix-map thinlto

# Map backends to their compose profiles
PROFILES_autotools := autotools
PROFILES_azblob := azblob
PROFILES_basedirs := basedirs redis memcached s3 azblob webdav
PROFILES_clang := clang
PROFILES_cmake := cmake
PROFILES_cmake-modules := cmake-modules
PROFILES_cmake-modules-v4 := cmake-modules-v4
PROFILES_coverage := coverage
PROFILES_file-prefix-map := file-prefix-map
PROFILES_gcc := gcc
PROFILES_memcached := memcached
PROFILES_memcached-deprecated := memcached
PROFILES_multilevel := multilevel redis memcached s3 azblob webdav
PROFILES_multilevel-chain := multilevel-chain redis memcached s3
PROFILES_redis := redis
PROFILES_redis-deprecated := redis
PROFILES_redis-sentinel := redis
PROFILES_s3 := s3
PROFILES_thinlto := thinlto
PROFILES_webdav := webdav
PROFILES_zstd := zstd

# Map backends to their services
SERVICES_autotools :=
SERVICES_azblob := azurite azurite-setup
SERVICES_basedirs := redis memcached silo silo-setup azurite azurite-setup webdav
SERVICES_clang :=
SERVICES_cmake :=
SERVICES_cmake-modules :=
SERVICES_cmake-modules-v4 :=
SERVICES_coverage :=
SERVICES_file-prefix-map :=
SERVICES_gcc :=
SERVICES_memcached := memcached
SERVICES_memcached-deprecated := memcached
SERVICES_multilevel := redis memcached silo silo-setup azurite azurite-setup webdav
SERVICES_multilevel-chain := redis memcached silo silo-setup
SERVICES_redis := redis
SERVICES_redis-deprecated := redis
SERVICES_redis-sentinel := redis-sentinel-master redis-sentinel-replica redis-sentinel
SERVICES_s3 := silo silo-setup
SERVICES_thinlto :=
SERVICES_webdav := webdav
SERVICES_zstd :=

help:
	@echo "sccache Integration Tests"
	@echo ""
	@echo "Available targets:"
	@echo "  make build                   Build sccache binary"
	@echo ""
	@echo "Backend Storage Tests:"
	@echo "  make test-redis              Run Redis (new endpoint) test"
	@echo "  make test-redis-deprecated   Run Redis (deprecated) test"
	@echo "  make test-redis-sentinel     Run Redis Sentinel failover test"
	@echo "  make test-memcached          Run Memcached (new endpoint) test"
	@echo "  make test-memcached-deprecated Run Memcached (deprecated) test"
	@echo "  make test-s3                 Run S3/Silo test"
	@echo "  make test-azblob             Run Azure Blob Storage test"
	@echo "  make test-webdav             Run WebDAV test"
	@echo ""
	@echo "Compiler Integration Tests:"
	@echo "  make test-gcc                Run GCC compiler test"
	@echo "  make test-clang              Run Clang compiler test"
	@echo ""
	@echo "Build System Tests:"
	@echo "  make test-cmake              Run CMake integration test"
	@echo "  make test-cmake-modules      Run CMake C++20 modules test"
	@echo "  make test-cmake-modules-v4   Run CMake 4.x C++20 modules test"
	@echo "  make test-autotools          Run Autotools integration test"
	@echo "  make test-thinlto            Run ThinLTO backend jobs (lld DTLTO) test"
	@echo ""
	@echo "Advanced Tests:"
	@echo "  make test-coverage           Run Rust coverage instrumentation test"
	@echo "  make test-zstd               Run ZSTD compression levels test"
	@echo "  make test-basedirs           Run basedirs test across all backends"
	@echo "  make test-file-prefix-map    Run basedirs vs -ffile-prefix-map test"
	@echo "  make test-multilevel         Run multi-level cache test across all backends"
	@echo "  make test-multilevel-chain   Run multi-level backfill chain test (4 levels)"
	@echo ""
	@echo "  make test-backends           Run all backend tests"
	@echo "  make clean                   Stop all services and clean up"
	@echo "  make help                    Show this help"
	@echo ""
	@echo "Coverage Collection:"
	@echo "  Run any test with WITH_COVERAGE=1 to collect coverage data"
	@echo "  Example: WITH_COVERAGE=1 make test-redis"
	@echo "  Example: WITH_COVERAGE=1 make test-backends"
	@echo "  make coverage-report         Generate lcov report from collected data"
	@echo "  make coverage-clean          Clean coverage artifacts"

build: $(SCCACHE_BIN) $(PROJECT_ROOT)/target/integration-cargo-cache $(COVERAGE_DIR)/profraw

# Create a persistent cargo cache for integration tests, used to avoid re-downloading dependencies
$(PROJECT_ROOT)/target/integration-cargo-cache:
	@mkdir -p $@

$(COVERAGE_DIR)/profraw:
	@mkdir -p $@

$(SCCACHE_BIN): $(PROJECT_ROOT)/Cargo.toml $(PROJECT_ROOT)/Cargo.lock \
               | $(PROJECT_ROOT)/target/integration-cargo-cache $(COVERAGE_DIR)/profraw
	$(call group,Building $*)
ifdef WITH_COVERAGE
	@echo "Building sccache with coverage instrumentation in Docker..."
else
	@echo "Building sccache in Docker..."
endif
	@docker run --rm \
		-v $(PROJECT_ROOT):/sccache \
		-v $(PROJECT_ROOT)/target/integration-cargo-cache:/usr/local/cargo/registry \
		-w /sccache \
		-e OPENSSL_NO_VENDOR=1 \
		$(if $(WITH_COVERAGE),-e RUSTFLAGS="-Cinstrument-coverage -Ccodegen-units=1 -Copt-level=0 -Coverflow-checks=off" -e CARGO_INCREMENTAL=0 -e "LLVM_PROFILE_FILE=/tmp/build-%p-%m.profraw") \
		docker.io/library/rust:latest \
		bash -c "apt-get update -qq && apt-get install -y -qq libssl-dev pkg-config && \
		         cargo build --all-features $(BUILD_TARGET_DIR) && \
		         $(CHOWN_BACK) target"
	@echo "Binary built: $(SCCACHE_BIN)"
	@ls -lh $(SCCACHE_BIN)
	$(call endgroup)

define profiles
$(foreach profile,$(PROFILES_$(1)),--profile $(profile))
endef

# Pattern rule for cleaning backends
clean-%:
	docker compose $(call profiles,$*) down -v

# Pattern rule for testing backends
test-%: build clean-%
	$(call group,Testing $*)
	@echo "Testing $*..."
	@docker compose $(call profiles,$*) up -d $(filter-out %-setup,$(SERVICES_$*))
	@# Synchrnously run *-setup services since podman compose doesn't reliable
	@# respect 'depends_on: service_completed_successfully'.
	@for s in $(filter %-setup,$(SERVICES_$*)); do \
		docker compose $(call profiles,$*) run --rm $$s || exit 1; \
	done
	@rm -f $(COVERAGE_DIR)/sccache.log
	@docker compose $(call profiles,$*) run --rm test-$*
	@docker compose $(call profiles,$*) down
	@echo "$* test completed"
	$(call endgroup)

test-backends: $(addprefix test-,$(BACKENDS))
	@echo "All backend tests completed"

test-tools: $(addprefix test-,$(TOOLS))
	@echo "All backend tests completed"

test: test-backends test-tools
	@echo "All tests completed"

coverage-report:
	@echo "Generating coverage report from integration tests..."
	@if [ ! -d "$(PROJECT_ROOT)/target/integration-coverage/profraw" ]; then \
		echo "Error: No coverage data found."; \
		echo "Run tests with: WITH_COVERAGE=1 make test-<name>"; \
		exit 1; \
	fi
	@if [ -z "$$(find $(PROJECT_ROOT)/target/integration-coverage/profraw -name '*.profraw' 2>/dev/null)" ]; then \
		echo "Error: No .profraw files found in coverage directory."; \
		echo "Run tests with: WITH_COVERAGE=1 make test-<name>"; \
		exit 1; \
	fi
	$(call group,Generating coverage report)
	@echo "Generating coverage report..."
	@docker run --rm \
		-v $(PROJECT_ROOT):/sccache \
		-v $(PROJECT_ROOT)/target/integration-cargo-cache:/usr/local/cargo/registry \
		-v sccache-coverage-tools:/usr/local/cargo/bin \
		-v sccache-rustup:/usr/local/rustup \
		-w /sccache \
		docker.io/library/rust:latest \
		bash -c "rustup component add llvm-tools 2>/dev/null || true && \
		         (which grcov >/dev/null 2>&1 || cargo install grcov --locked) && \
		         mkdir -p target/integration-coverage/reports && \
		         grcov target/integration-coverage/profraw \
		           --binary-path target/coverage/debug \
		           --source-dir . \
		           --output-type lcov \
		           --output-path target/integration-coverage/reports/lcov.info \
		           --branch \
		           --ignore-not-existing \
		           --ignore '/*' \
		           --ignore 'build.rs' \
		           --excl-br-line '^\s*((debug_)?assert(_eq|_ne)?!|#\[derive\()' && \
		         $(CHOWN_BACK) target/integration-coverage"
	$(call endgroup)
	@echo ""
	@echo "Coverage report generated:"
	@echo "  $(PROJECT_ROOT)/target/integration-coverage/reports/lcov.info"
	@echo ""
	@echo "View summary with: lcov --summary target/integration-coverage/reports/lcov.info"

clean:
	@echo "Cleaning coverage artifacts..."
	@rm -rf $(PROJECT_ROOT)/target/integration-coverage
	@echo "Coverage artifacts cleaned"
	@echo "Stopping and removing all test services..."
	@docker compose --profile '*' down -v
	@echo "Cleanup complete"
