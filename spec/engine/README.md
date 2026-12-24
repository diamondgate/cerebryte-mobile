# Engine spec files

Protocol test vectors from the Cerebryte engine ([diamondgate/cerebryte](https://github.com/diamondgate/cerebryte), Apache-2.0 like this repo), copied unmodified from the commit pinned in `PIN.json`. `npm run check:engine-spec` detects drift offline, against the pinned hashes, and fails on any missing, changed or extra file; `node scripts/sync-engine-spec.mjs --verify` proves provenance by downloading each file at the pinned commit and comparing hashes. CI runs both.

To move the pin, run `node scripts/sync-engine-spec.mjs <commit>` with the full engine commit sha and commit the result. To vendor another file, first add its entry to `PIN.json`, named after its source file, with a placeholder `sha256` of 64 zeros; the sync replaces it. Sources must be JSON files in the engine's `spec/vectors/` or `Tests/CerebryteProtocolTests/Resources/`.
