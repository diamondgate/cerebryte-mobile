import js from '@eslint/js';
import prettier from 'eslint-config-prettier';
import { builtinModules } from 'node:module';
import tseslint from 'typescript-eslint';

const portable = 'core is pure TypeScript shared by every platform';
const testOnly = 'packages/core/test holds test-only code, which the core and apps never import';

export default tseslint.config(
  { ignores: ['**/dist', '**/.expo', '**/expo-env.d.ts', '**/node_modules'] },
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
      'no-restricted-imports': [
        'error',
        {
          patterns: [
            { regex: '^react($|[-/])', message: portable },
            {
              regex: '(^|/)(@?expo([-/]|$)|@react-navigation(/|$)|[^/]*react-native)',
              message: portable,
            },
            { group: ['node:*'], message: portable },
            { regex: '(^|/)test(/|$)', message: testOnly },
          ],
          paths: builtinModules.map((name) => ({ name, message: portable })),
        },
      ],
      // A dynamic import would get past no-restricted-imports.
      'no-restricted-syntax': ['error', { selector: 'ImportExpression', message: portable }],
    },
  },
  {
    files: ['apps/**'],
    rules: {
      'no-restricted-imports': [
        'error',
        { patterns: [{ regex: '(^|/)core/test(/|$)', message: testOnly }] },
      ],
      'no-restricted-syntax': [
        'error',
        {
          selector: 'ImportExpression[source.value=/(^|\\/)core\\/test(\\/|$)/]',
          message: testOnly,
        },
      ],
    },
  },
  prettier,
);
