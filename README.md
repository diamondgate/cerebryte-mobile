# cerebryte-mobile

Mobile app for remote management of Cerebryte fleets — status, logs, job submission, and alerts, direct or via cerebryte-neuron

## Layout

npm workspaces:

- `packages/core`: pure TypeScript shared by both platforms. It imports nothing from React Native or Expo, and no package at all: its cryptography is all behind an injected `CryptoProvider`. It holds the signed-object, sealed-box and session protocols, and the session client, which opens a session with the coordinator, carries one request at a time and never sends one again on its own. It reaches the coordinator through a `SessionCarrier`: `createDirectHttpCarrier`, over an injected fetch, goes straight to it on the LAN or a VPN. The app supplies the roster through the `SessionRoster` port.
- `packages/core/test`: test-only helpers, among them a crypto provider over Node's WebCrypto, the session's responder side, and an in-memory coordinator built on it. The core never imports them and does not export them.
- `packages/crypto-native`: the app's native `CryptoProvider`, an Expo module for iOS and Android over the platform's own cryptography, and the session client's monotonic clock. It implements the hashes and random bytes natively on both platforms, and verification, X-Wing, HPKE and AES-GCM on iOS; see [its README](packages/crypto-native/README.md).
- `apps/mobile`: the Expo (React Native) app for iOS and Android. So far it has one placeholder screen.
- `spec/engine`: protocol test vectors vendored from the engine at a pinned commit; see [spec/engine/README.md](spec/engine/README.md).

## Development

Needs Node.js 24.8 or later: the core's tests sign with ML-DSA-65 contexts through Node's WebCrypto. From the repository root:

```sh
npm ci
```

| Command                     | What it does                                           |
| --------------------------- | ------------------------------------------------------ |
| `npm run typecheck`         | Type-checks every workspace                            |
| `npm run lint`              | Runs ESLint                                            |
| `npm run format:check`      | Checks formatting with Prettier                        |
| `npm run format`            | Rewrites files with Prettier                           |
| `npm test`                  | Runs the unit tests with Vitest                        |
| `npm run check:engine-spec` | Checks spec/engine against its pin, offline            |
| `npm run vectors:native`    | Writes the provider transcript the native tests replay |

In `apps/mobile`, `npm start` starts the Expo development server and `npm run export` bundles the app for iOS and Android without any credentials.

The `ci` GitHub Actions workflow runs all of these checks, plus the export and the engine spec's provenance check (its files match the engine repo at the pinned commit, which is on the engine's `main`), on every pull request and push to `main`. It only checks: it holds no secrets and never deploys, signs or publishes.

The `native` workflow tests the native module's CryptoKit code on an iOS Simulator, replaying the provider transcript `npm run vectors:native` writes, and builds the app with the module for the iOS Simulator and for Android, when a pull request changes something those read, and on every push to `main`. It is check-only in the same way.

## Contributing

After cloning, run once:

```sh
scripts/setup-dev.sh
```

It installs [gitleaks](https://github.com/gitleaks/gitleaks) (via Homebrew where available) and enables the repo's git hooks from `.githooks/`. The pre-commit hook blocks any commit whose staged changes contain a secret. The `gitleaks` GitHub Actions workflow runs the same check on every pull request and push to `main`, and GitHub push protection blocks known secret formats at push time.

When bumping gitleaks, keep the local version and `GITLEAKS_VERSION` in `.github/workflows/gitleaks.yml` in step.

### Issues

Issues follow the Cerebryte project's [issue conventions](https://github.com/diamondgate/cerebryte/blob/main/CONTRIBUTING.md#issues): titles read `Area: plain sentence`, every issue carries one type label (`bug`, `enhancement` or `documentation`, plus `security`, `github-actions` or `deferred` where they fit), and the **Bug** and **Enhancement** forms set the body sections. Report security vulnerabilities privately through GitHub's vulnerability reporting, never in a public issue.
