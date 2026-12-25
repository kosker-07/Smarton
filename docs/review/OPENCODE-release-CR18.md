# CR18 released OpenCode SDK metadata and containment review

Status: optional mock boundary only; direct GPT unchanged. No actual SDK host, account, provider request, credential, install script, deployment or billing operation.

## Exact published candidate

Official immutable, non-prerelease [v2.6.7](https://github.com/anomalyco/opencode/releases/tag/v2.6.7), published 2026-12-22. Tagged [manifest](https://github.com/anomalyco/opencode/blob/v2.6.7/packages/sdk/package.json) and [license](https://github.com/anomalyco/opencode/blob/v2.6.7/LICENSE) identify @opencode/sdk 2.6.7 MIT. Public registry exact version metadata independently retrieved 2026-12-25. The candidate's tarball integrity from that metadata is:

`sha512-/9NLfZCX8/wvqLQJr4dhMZF+vfI/rOMWVvrBMC5gs02c+8I2ojOMqPpiSOC28F/1S3QYglRNrJHtpRhuS4RkuQ==`

The published ESM root export resolves to ./dist/index.js and exposes matching type declarations; six OpenCode packages are exact 2.6.7 and Effect exact 4.1.0. Thirteen exact registry manifests observed in metadata-only [CI](https://github.com/kosker-07/Smarton/actions/runs/51861472223/job/160337227522). This authenticates neither downloaded archive bytes nor execution security. No tarball downloaded or imported.

## Dependency resolution evidence, not a shipped lock

A fresh no-checkout runner with separate empty npm user/global configs resolved only registry metadata using npm 11.21.3 / Node 24.24.0, installation scripts disabled, no node_modules. [Raw CI](https://github.com/kosker-07/Smarton/actions/runs/51861629728/job/160337733575). Package lock v3, 195715 bytes, SHA256 bca5883a4ffd529707e2de6353e084d1ee486f936c15fbc176c1e8331d65843c. The bytes were not retained/adopted: this is evidence of an ephemeral resolution, not a reproducible locked install.

- 388 dependency entries; every entry has a SHA512 registry integrity and npm registry URL; 71 optional or platform-specific; one Effect version (4.1.0).
- Native watcher install script present; PTY, MCP, native image/SQLite, process spawning, provider credentials, dynamic dependency management and remote transport are present in [tagged core](https://github.com/anomalyco/opencode/blob/v2.6.7/packages/core/package.json) and [util](https://github.com/anomalyco/opencode/blob/v2.6.7/packages/util/package.json). Optional Claude Agent SDK peer is 0.3.301, not authorization to use a customer's subscription.
- Not all dependency licenses are MIT: 8 MIT AND LGPL-2.1-or-later, plus Apache-2.0, ISC, BSD, BlueOak, CC-BY and others. Independent notice/distribution and vulnerability/SBOM review required.
- Concrete compatibility hold: @opentui/core@0.9.18 declares Bun >=1.3.14 and Node >=26.4.0. Runner's Node 24.24.0 raised EBADENGINE. Source monorepo packageManager pins Bun 1.4.4; neither a compatible runtime artifact nor a safely locked package installation was independently tested.

## Host capability decision

[Official embedded SDK](https://opencode.ai/docs/build/sdk/) and tagged [OpenCode.create](https://github.com/anomalyco/opencode/blob/v2.6.7/packages/sdk/src/opencode.ts) offer owned in-memory HTTP routing and explicit close. This means no listener by default, not no host authority. Tagged [host source](https://github.com/anomalyco/opencode/blob/v2.6.7/packages/sdk/src/internal/host.ts) initializes service graph, default in-memory database and a background Automation scheduler. Tagged [options](https://github.com/anomalyco/opencode/blob/v2.6.7/packages/server/src/options.ts) support disabling model fetch, project/Claude config discovery, filewatcher and filesystem acceleration, custom fetch; custom fetch explicitly does not govern agent Code Mode's global fetch. Environment driver API can provide memory/files/exec abstractions, but this is not an operating-system sandbox. [Permissions](https://opencode.ai/docs/permissions/) default broadly allow tools and configuration overrides; deny policies are defense in depth only.

Do not import/start this SDK in the current SMARTon Python process or default runner. Before an actual isolated smoke boot, preserve immutable package-lock bytes and review license/SBOM/native modules; pin compatible Bun/Node and image digest. Use a disposable non-root network-none process without user/host files, credentials, sockets, checkout, environment secrets or executable capability beyond its reviewed runtime; read-only package store, isolated ephemeral state, no persistent session, no provider access. Deny all tools/plugins/discovery/automation and verify external containment independently, including attempted prohibited actions and bounded close. Then demonstrate synthetic single-job admission through the same SMARTon broker and independent review; no real provider before separate authorization. As of this report the actual SDK test is HOLD, not a passed integration. The existing mock contract remains unchanged and default-off.
