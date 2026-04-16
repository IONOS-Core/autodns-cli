---
name: build
description: Cross-compile autodns-cli for macOS ARM64 and Linux x86_64, then verify binaries
disable-model-invocation: true
allowed-tools: Bash(make *) Bash(file *) Bash(./bin/*)
---

Cross-compile the project and verify the output:

1. Run `make build` to compile for both targets
2. Run `file bin/*` to verify architectures (Mach-O arm64, ELF x86-64)
3. Run `./bin/autodns-cli-darwin-arm64 --version` to confirm version string
4. Report binary sizes
