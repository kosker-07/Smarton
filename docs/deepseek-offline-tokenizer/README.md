# Pinned offline DeepSeek tokenizer evidence — review only

This additive review package contains the existing offline-only adapter, not a production transport activation. No model weights, tokenizer artifacts, native wheel, credentials, customer evidence, or provider call are included. Do not register it as an approved production configuration or create a startup approval marker.

The tokenizer is only a local estimate using the pinned official framing implementation. Provider-side framing is not established, and the API's actual usage is authoritative. The existing adapter intentionally returns conservative admission input 1,048,576, while the current transport caps total sent context at 1,000,000. This mismatch intentionally denies any real send. Never substitute a guessed local count or guessed framing overhead; full-context reserve 319,488 micro-USD for maximum output is not an invoice. The 1,048,576-byte outer payload and 65,536-byte aggregate source limits are still enforced.

## Reproduce locally from clean, trusted storage

Run from the SMARTon repository root. Use a new operator-owned directory outside the repository, with no symlink parents. No model checkpoint or model runtime is downloaded. The commands below fetch only official tokenizer files and one pinned binary tokenizer wheel; no provider API, customer data or Secret is used. The pinned tokenizer release is `deepseek-ai/DeepSeek-V4.1-Flash-1214` revision `8108c1f477ea07125394e8be834696f6f9b13cfe` and all digests are fixed in `tokenizer-manifest.json` and the adapter. Do not execute any unverified downloaded code or install a different wheel. Use Linux x86-64 CPython 3.9+ for the specified wheel.

```sh
set -eu
B=/absolute/operator-owned/new/deepseek-tokenizer-bundle
mkdir -p "$B/official/encoding" "$B/wheels" "$B/deps"
for f in tokenizer-manifest.json pricing-evidence.json requirements-tokenizer.txt; do
  cp "docs/deepseek-offline-tokenizer/$f" "$B/"
done
BASE=https://huggingface.co/deepseek-ai/DeepSeek-V4.1-Flash-1214/resolve/8108c1f477ea07125394e8be834696f6f9b13cfe
for f in tokenizer.json tokenizer_config.json LICENSE encoding/encoding.py; do
  curl --fail --silent --show-error --location --proto '=https' --tlsv1.2 "$BASE/$f" -o "$B/official/$f"
done
# Verify all pins before any import or wheel installation.
(cd "$B" && sha256sum -c <<'PINS'
64886533d4dbee01e929bfade8fd2db718444c6ee2f778131d930265c77ed3ee  tokenizer-manifest.json
cf0a46f704b2762fb3755af2f929baa3be5c30aa8c696a3f233ef0f9dd7c6264  pricing-evidence.json
c90dfa01249db1be4245780a052ede752e1361c612ac6d08e2bdada7d599476b  official/tokenizer.json
6ac8c8dc065ed118161d02dd532749ae3f52c243deac27872134fae2f50d8547  official/tokenizer_config.json
f2c6c602815669d292889e5be8c802f2ed950653b77999b1584e8e6aed25d040  official/LICENSE
bd194ea0bb5f65f0ceb16d9c7264edcc78e7abfee39b3722d943813626c5487f  official/encoding/encoding.py
PINS
)
python3 -m pip download --index-url https://pypi.org/simple --no-deps --only-binary=:all: --require-hashes --dest "$B/wheels" -r "$B/requirements-tokenizer.txt"
W=tokenizers-0.22.2-cp39-abi3-manylinux_2_17_x86_64.manylinux2014_x86_64.whl
(cd "$B/wheels" && printf '%s  %s\n' 369cc9fc8cc10cb24143873a0d95438bb8ee257bb80c71989e3ee290e8d72c67 "$W" | sha256sum -c -)
python3 -m pip install --no-index --no-deps --only-binary=:all: --require-hashes --find-links "$B/wheels" --target "$B/deps" -r "$B/requirements-tokenizer.txt"
SMARTON_DEEPSEEK_TOKENIZER_BUNDLE="$B" PYTHONPATH=.:tests/skills PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest discover -s tests/offline -p test_deepseek_tokenizer_evidence.py -v
```

The review test deliberately requires the bundle directory, fails instead of creating mock evidence when artifacts are absent, and uses the repository's existing fictional GM fixture. It is separate from normal unit-test discovery and does not need a provider account or startup integration. Reviewer's evidence, startup deployment and any actual transport activation are distinct gates. Neither a successful offline test nor this README establishes provider framing compatibility, production usage authority, or billing settlement.
