import tseslint from 'typescript-eslint';
import importPlugin from 'eslint-plugin-import';

export default tseslint.config(
  {
    ignores: ['dist/**', 'node_modules/**', 'coverage/**'],
  },
  {
    files: ['**/*.ts'],
    languageOptions: {
      parser: tseslint.parser,
      parserOptions: {
        project: './tsconfig.json',
        tsconfigRootDir: import.meta.dirname,
      },
    },
    plugins: {
      '@typescript-eslint': tseslint.plugin,
      import: importPlugin,
    },
    rules: {
      '@typescript-eslint/no-explicit-any': 'error',
      '@typescript-eslint/no-unused-vars': ['error', { argsIgnorePattern: '^_' }],
      '@typescript-eslint/explicit-function-return-type': 'warn',
      '@typescript-eslint/no-floating-promises': 'error',
      'import/no-restricted-paths': [
        'error',
        {
          zones: [
            {
              target: './src/domain',
              from: ['./src/adapters', './src/infrastructure'],
              message: 'Domain layer must not import from adapters or infrastructure.',
            },
            {
              target: './src/application',
              from: ['./src/adapters', './src/infrastructure'],
              message: 'Application layer must not import from adapters or infrastructure.',
            },
            {
              target: './src/ports',
              from: ['./src/adapters', './src/infrastructure'],
              message: 'Port interfaces must not import from adapters or infrastructure.',
            },
          ],
        },
      ],
    },
  }
);
