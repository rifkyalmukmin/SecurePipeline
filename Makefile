ROOT := $(abspath $(dir $(lastword $(MAKEFILE_LIST))))
export PATH := $(ROOT)/.tools:$(PATH)

.PHONY: tools verify demo-image

tools:
	$(ROOT)/scripts/install-tools.sh

verify: tools
	$(ROOT)/scripts/scan-repo.sh

demo-image: tools
	$(ROOT)/scripts/demo-vulnerable-image.sh
