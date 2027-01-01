import js from '@eslint/js'
import jsxA11y from 'eslint-plugin-jsx-a11y'
import react from 'eslint-plugin-react'
import reactHooks from 'eslint-plugin-react-hooks'
import globals from 'globals'
import tseslint from 'typescript-eslint'

/**
 * SEC-W01 (MT32) : aucune insertion d'HTML. react/no-danger interdit dangerouslySetInnerHTML ; no-restricted-syntax
 * interdit innerHTML, outerHTML, insertAdjacentHTML, document.write, srcdoc et createContextualFragment.
 * SEC02 / SEC04 : aucun stockage du navigateur (localStorage, sessionStorage, indexedDB), sauf le transit PKCE.
 */
const noHtml = [
  { selector: "AssignmentExpression[left.property.name='innerHTML']", message: 'innerHTML interdit (SEC-W01).' },
  { selector: "AssignmentExpression[left.property.name='outerHTML']", message: 'outerHTML interdit (SEC-W01).' },
  { selector: "CallExpression[callee.property.name='insertAdjacentHTML']", message: 'insertAdjacentHTML interdit (SEC-W01).' },
  { selector: "CallExpression[callee.property.name='createContextualFragment']", message: 'createContextualFragment interdit (SEC-W01).' },
  { selector: "MemberExpression[object.name='document'][property.name=/^write(ln)?$/]", message: 'document.write interdit (SEC-W01).' },
  { selector: "JSXAttribute[name.name='srcDoc']", message: 'srcDoc interdit (SEC-W01).' },
]

const noStorage = [
  { name: 'localStorage', message: 'Stockage du navigateur interdit (SEC02, SEC04).' },
  { name: 'sessionStorage', message: 'Stockage du navigateur interdit (SEC02, SEC04), sauf src/auth/pkceTransit.ts.' },
  { name: 'indexedDB', message: 'IndexedDB interdit (SEC04).' },
]

export default tseslint.config(
  { ignores: ['dist', 'dist-mock', 'node_modules', 'playwright-report', 'test-results', 'dev-dist'] },
  js.configs.recommended,
  ...tseslint.configs.recommended,
  {
    files: ['**/*.{ts,tsx}'],
    languageOptions: { globals: { ...globals.browser } },
    plugins: { react, 'react-hooks': reactHooks, 'jsx-a11y': jsxA11y },
    settings: { react: { version: 'detect' } },
    rules: {
      ...react.configs.recommended.rules,
      ...react.configs['jsx-runtime'].rules,
      ...reactHooks.configs.recommended.rules,
      ...jsxA11y.configs.recommended.rules,
      'react/no-danger': 'error',
      'react/no-danger-with-children': 'error',
      'react/jsx-no-script-url': 'error',
      'react/jsx-no-target-blank': 'error',
      'no-eval': 'error',
      'no-implied-eval': 'error',
      'no-new-func': 'error',
      'no-console': 'error',
      'no-restricted-syntax': ['error', ...noHtml],
      'no-restricted-globals': ['error', ...noStorage],
      'no-restricted-properties': [
        'error',
        { object: 'window', property: 'localStorage', message: 'Stockage interdit (SEC02, SEC04).' },
        { object: 'window', property: 'sessionStorage', message: 'Stockage interdit (SEC02, SEC04).' },
        { object: 'window', property: 'indexedDB', message: 'IndexedDB interdit (SEC04).' },
      ],
      '@typescript-eslint/no-unused-vars': ['error', { argsIgnorePattern: '^_', varsIgnorePattern: '^_', destructuredArrayIgnorePattern: '^_' }],
    },
  },
  {
    // Seule exception : transit du vérificateur PKCE pendant la navigation vers iam (README, écart E1).
    files: ['src/auth/pkceTransit.ts'],
    rules: { 'no-restricted-globals': ['error', ...noStorage.filter((g) => g.name !== 'sessionStorage')] },
  },
  {
    // Outils de test et de développement (Node) : console autorisée ; tests lisant le stockage pour le vérifier.
    files: ['tests/**', 'e2e/**', 'scripts-dev/**', 'mock-server/**', '*.config.{ts,js}'],
    languageOptions: { globals: { ...globals.node, ...globals.browser } },
    rules: { 'no-console': 'off', 'no-restricted-globals': 'off', 'no-restricted-properties': 'off' },
  },
)
