# cerebryte-mobile

Mobile app for remote management of Cerebryte fleets — status, logs, job submission, and alerts, direct or via cerebryte-neuron

## Layout

npm workspaces:

- `packages/core`: pure TypeScript shared by both platforms. It imports nothing from React Native or Expo.
- `packages/core/test`: test-only helpers, among them a crypto provider over Node's WebCrypto. The core never imports them and does not export them.
- `apps/mobile`: the Expo (React Native) app for iOS and Android. So far it has one placeholder screen.
- `spec/engine`: protocol test vectors vendored from the engine at a pinned commit; see [spec/engine/README.md](spec/engine/README.md).

## Development

Needs Node.js 24.8 or later: the core's tests sign with ML-DSA-65 contexts through Node's WebCrypto. From the repository root:

```sh
npm ci
```

| Command                     | What it does                                |
| --------------------------- | ------------------------------------------- |
| `npm run typecheck`         | Type-checks every workspace                 |
| `npm run lint`              | Runs ESLint                                 |
| `npm run format:check`      | Checks formatting with Prettier             |
| `npm run format`            | Rewrites files with Prettier                |
| `npm test`                  | Runs the unit tests with Vitest             |
| `npm run check:engine-spec` | Checks spec/engine against its pin, offline |

In `apps/mobile`, `npm start` starts the Expo development server and `npm run export` bundles the app for iOS and Android without any credentials.

The `ci` GitHub Actions workflow runs all of these checks, plus the export and the engine spec's provenance check (its files match the engine repo at the pinned commit, which is on the engine's `main`), on every pull request and push to `main`. It only checks: it holds no secrets and never deploys, signs or publishes.

## Contributing

After cloning, run once:

```sh
scripts/setup-dev.sh
```

It installs [gitleaks](https://github.com/gitleaks/gitleaks) (via Homebrew where available) and enables the repo's git hooks from `.githooks/`. The pre-commit hook blocks any commit whose staged changes contain a secret. The `gitleaks` GitHub Actions workflow runs the same check on every pull request and push to `main`, and GitHub push protection blocks known secret formats at push time.

When bumping gitleaks, keep the local version and `GITLEAKS_VERSION` in `.github/workflows/gitleaks.yml` in step.

### Issues

Issues follow the Cerebryte project's [issue conventions](https://github.com/diamondgate/cerebryte/blob/main/CONTRIBUTING.md#issues): titles read `Area: plain sentence`, every issue carries one type label (`bug`, `enhancement` or `documentation`, plus `security`, `github-actions` or `deferred` where they fit), and the **Bug** and **Enhancement** forms set the body sections. Report security vulnerabilities privately through GitHub's vulnerability reporting, never in a public issue.
