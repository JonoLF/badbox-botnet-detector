.PHONY: check fix format test indicators release

check:
	./scripts/check.sh

fix:
	./scripts/fix.sh

format:
	./scripts/format.sh

test:
	./scripts/test.sh

indicators:
	./scripts/indicators.sh

release:
	./scripts/release.sh
