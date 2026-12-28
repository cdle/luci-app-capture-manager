import js from '@eslint/js';

export default [
  js.configs.recommended,
  {
    files: ['tools/**/*.mjs'],
    languageOptions: {ecmaVersion: 2023, sourceType: 'module', globals: {
      window: 'readonly', document: 'readonly', fetch: 'readonly',
      console: 'readonly', process: 'readonly', assert: 'readonly', setTimeout: 'readonly'
    }},
    rules: {'no-unused-vars': ['error', {args: 'none'}]}
  },
  {
    files: ['luci-app-capture-manager/htdocs/**/*.js'],
    languageOptions: {ecmaVersion: 2023, sourceType: 'script',
      parserOptions: {ecmaFeatures: {globalReturn: true}},
      globals: {
        window: 'readonly', document: 'readonly', URL: 'readonly', Blob: 'readonly',
        TextEncoder: 'readonly', Uint8Array: 'readonly', rpc: 'readonly', uqr: 'readonly',
        L: 'readonly', _: 'readonly', view: 'readonly', E: 'readonly'
      }},
    rules: {'no-unused-vars': ['error', {args: 'none'}]}
  }
];
