import js from '@eslint/js';
import prettier from 'eslint-config-prettier';
import { builtinModules } from 'node:module';
import tseslint from 'typescript-eslint';

const portable = 'core is pure TypeScript shared by every platform';
const testOnly =
  'packages/core/test holds test-only code, which the core, the native module and the apps never import';
const noRuntimePackages =
  'packages/core ships no runtime packages: its cryptography comes from the platform provider';
const nobleTestOnly = '@noble/* is a devDependency for the core test provider alone';

// What no file of the core but its tests imports.
const corePatterns = [
  { regex: '^react($|[-/])', message: portable },
  {
    regex: '(^|/)(@?expo([-/]|$)|@react-navigation(/|$)|[^/]*react-native)',
    message: portable,
  },
  { group: ['node:*'], message: portable },
  { regex: '(^|/)test(/|$)', message: testOnly },
];
const corePaths = builtinModules.map((name) => ({ name, message: portable }));
const noble = { group: ['@noble/*'], message: nobleTestOnly };
const dynamicNoble = {
  selector: 'ImportExpression[source.value=/^@noble\\//]',
  message: nobleTestOnly,
};

export default tseslint.config(
  {
    ignores: [
      '**/dist',
      '**/.expo',
      '**/expo-env.d.ts',
      '**/node_modules',
      // The native module's Android build output, its test reports included.
      'packages/crypto-native/android/build',
      'packages/crypto-native/android/.cxx',
    ],
  },
  js.configs.recommended,
  tseslint.configs.recommended,
  {
    rules: {
      '@typescript-eslint/consistent-type-imports': 'error',
      '@typescript-eslint/no-unused-vars': ['error', { argsIgnorePattern: '^_' }],
    },
  },
  {
    files: ['packages/core/**'],
    ignores: ['**/*.test.ts'],
    rules: {
      'no-restricted-imports': ['error', { patterns: corePatterns, paths: corePaths }],
      // A dynamic import would get past no-restricted-imports.
      'no-restricted-syntax': ['error', { selector: 'ImportExpression', message: portable }],
    },
  },
  {
    // The core's own code imports only its own modules. A package the workspace hoists, such as
    // the test provider's @noble/post-quantum, resolves from here too, so the manifest check alone
    // would not catch it. The rule replaces the one above for these files, so it repeats it.
    files: ['packages/core/src/**'],
    ignores: ['**/*.test.ts'],
    rules: {
      'no-restricted-imports': [
        'error',
        {
          patterns: [...corePatterns, { regex: '^[^./]', message: noRuntimePackages }],
          paths: corePaths,
        },
      ],
    },
  },
  {
    files: ['packages/core/src/**/*.test.ts'],
    rules: {
      'no-restricted-imports': ['error', { patterns: [noble] }],
      'no-restricted-syntax': ['error', dynamicNoble],
    },
  },
  {
    files: ['apps/**', 'packages/crypto-native/**'],
    rules: {
      'no-restricted-imports': [
        'error',
        { patterns: [{ regex: '(^|/)core/test(/|$)', message: testOnly }, noble] },
      ],
      'no-restricted-syntax': [
        'error',
        {
          selector: 'ImportExpression[source.value=/(^|\\/)core\\/test(\\/|$)/]',
          message: testOnly,
        },
        dynamicNoble,
      ],
    },
  },
  prettier,
);
