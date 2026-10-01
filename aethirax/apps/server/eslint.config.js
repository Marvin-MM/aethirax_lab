import tseslint from 'typescript-eslint';
import importPlugin from 'eslint-plugin-import';

export default tseslint.config(
  {
    ignores: ['dist/**', 'node_modules/**', 'coverage/**', 'src/generated/**', 'load/**'],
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
    // Without a TypeScript resolver the `.js` import specifiers never resolve
    // to their `.ts` sources and import/no-restricted-paths silently passes.
    settings: {
      'import/resolver': { typescript: { project: './tsconfig.json' } },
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
            // Bounded contexts (src/contexts/<ctx>/{domain,application,ports,adapters})
            // follow the same hexagonal rules as the legacy top-level layers.
            {
              target: './src/contexts/*/domain/**',
              from: ['./src/contexts/*/adapters/**', './src/contexts/*/application/**', './src/adapters/**', './src/infrastructure/**'],
              message: 'Context domain code must not import from application, adapters or infrastructure.',
            },
            {
              target: './src/contexts/*/application/**',
              from: ['./src/contexts/*/adapters/**', './src/adapters/**', './src/infrastructure/**'],
              message: 'Context application code must not import from adapters or infrastructure.',
            },
            {
              target: './src/contexts/*/ports/**',
              from: ['./src/contexts/*/adapters/**', './src/adapters/**', './src/infrastructure/**'],
              message: 'Context ports must not import from adapters or infrastructure.',
            },
          ],
        },
      ],
    },
  }
);
