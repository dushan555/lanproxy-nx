# lanproxy-nx: Switch builds run inside the lanproxy-build Docker image
# (devkitA64 + libnx). Set IN_DOCKER=1 to run the Switch steps directly
# (e.g. in CI).
VERSION := 0.1.3
BUILD_UNIX := $(shell date +%s)
export LANPROXY_BUILD_UNIX := $(BUILD_UNIX)
DOCKER_IMAGE := lanproxy-build

ifeq ($(IN_DOCKER),1)
  SW :=
else
  SW := docker run --rm -v "$(CURDIR)":/src -w /src $(DOCKER_IMAGE)
endif

.PHONY: all docker-image libstratosphere sysmodule overlay release host-test clean

all: sysmodule overlay

docker-image:
	docker build -t $(DOCKER_IMAGE) docker

# Atmosphère's libstratosphere (submodule, pinned like tailscale-nx).
LIBSTRAT := third_party/Atmosphere/libraries/libstratosphere/lib/nintendo_nx_arm64_armv8a/release/libstratosphere.a
ATMOSPHERE_PATCHES := $(sort $(wildcard patches/atmosphere-*.patch))
libstratosphere: $(LIBSTRAT)
$(LIBSTRAT): $(ATMOSPHERE_PATCHES)
	@for p in $(ATMOSPHERE_PATCHES); do \
	  git -C third_party/Atmosphere apply --reverse --check ../../$$p 2>/dev/null || \
	  git -C third_party/Atmosphere apply ../../$$p || exit 1; \
	done
	$(SW) make -C third_party/Atmosphere/libraries/libstratosphere -j8

sysmodule: $(LIBSTRAT)
	$(SW) make -C switch/sysmodule LANPROXY_BUILD_UNIX=$(BUILD_UNIX) dist

overlay:
	$(SW) make -C switch/overlay

# Release zip for the SD card root: dist/lanproxy-nx-<version>.zip
release:
	tools/package-release.sh $(VERSION)

# Host tests: SOCKS5 handshake + destination classification, no Switch needed.
host-test:
	$(CXX) -std=c++17 -Wall -Wextra -O1 -g -fsanitize=address,undefined \
	  -Inative/socks -Inative/ctl -o /tmp/lanproxy-host-test tests/host_test.cpp native/socks/socks5.cpp
	/tmp/lanproxy-host-test

clean:
	$(SW) make -C switch/sysmodule clean
	$(SW) make -C switch/overlay clean
