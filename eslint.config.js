import js from '@eslint/js';
import prettier from 'eslint-config-prettier';
import { builtinModules } from 'node:module';
import tseslint from 'typescript-eslint';

const portable = 'core is pure TypeScript shared by every platform';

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
            {
              regex: '^(react|react-native|expo|@react-native|@expo)($|[-/])',
              message: portable,
            },
            { group: ['node:*'], message: portable },
          ],
          paths: builtinModules.map((name) => ({ name, message: portable })),
        },
      ],
    },
  },
  prettier,
);
