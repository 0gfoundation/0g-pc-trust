import { envPinScript } from '@/lib/visibility'

/**
 * Marks a page as belonging to one environment (a certificate page): its blocks render
 * for that environment whatever the switch says. The inline script sets <html data-env>
 * while the page is still parsing; on client-side navigation, where React does not run
 * it, EnvSync reads data-env-pin instead.
 */
export function EnvPin({ env }: { env: string }) {
  return <script data-env-pin={env} dangerouslySetInnerHTML={{ __html: envPinScript(env) }} />
}
