// Génère security/www-headers.*.cli depuis security/headers.ts (SEC-W01). Usage : npm run security:cli
import { writeFileSync } from 'node:fs'
import { CLI_TARGETS, jbossCli } from '../security/headers.ts'

for (const t of CLI_TARGETS) {
  writeFileSync(new URL(`../${t.file}`, import.meta.url), jbossCli(t.domain, t.from), 'utf8')
  console.log(`écrit : ${t.file}`)
}
