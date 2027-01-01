// Génère security/www-headers.*.cli depuis security/headers.ts (SEC-W01). Usage : npm run security:cli
import { readFileSync, writeFileSync } from 'node:fs'
import { cliTargets, DEV_PROPERTIES, jbossCli } from '../security/headers.ts'

const devProperties = readFileSync(new URL(`../${DEV_PROPERTIES}`, import.meta.url), 'utf8')
for (const t of cliTargets(devProperties)) {
  writeFileSync(new URL(`../${t.file}`, import.meta.url), jbossCli(t.domain, t.from), 'utf8')
  console.log(`écrit : ${t.file}`)
}
