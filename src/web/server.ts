import { CentralRoutingStore } from '../config/llm-central-store.js'
import { ProviderCatalog } from '../config/provider-catalog.js'
import { createClient, type SupabaseClient } from '@supabase/supabase-js'
/**
 * Fastify bootstrap: assembles the HTTP server, registers plugins and routes,
 * and owns the DB lifecycle via the close hook.
 * @module dsh-server-login/web/server
 */

import Fastify, { type FastifyInstance } from 'fastify'
import fastifyStatic from '@fastify/static'
import { fileURLToPath } from 'node:url'
import { dirname, join } from 'node:path'
import type { ServerConfig } from '../config.js'
import { createDbAdapter, type DbAdapter, type PublicUser } from '../db/index.js'
import { createUserFs } from '../fs/provider.js'
import { sanitizeAllTenantCredentials } from '../fs/local-user-fs.js'
import type { UserFs } from '../fs/user-fs.js'
import { hashUid } from '../isolation.js'
import { LocalSpawner } from '../supervisor/orchestrator.js'
import { platformApiKey } from '../supervisor/platform-key.js'
import { K8sSpawner } from '../supervisor/k8s-spawner.js'
import { createIdentitySigner, type IdentitySigner } from '../identity.js'
import { registerDshProxy } from '../supervisor/proxy.js'
import type { Spawner } from '../supervisor/spawner.js'
import { csrfGuard } from './middleware/csrf.js'
import { rateLimit } from './middleware/rate-limit.js'
import { authRoutes } from './routes/auth.js'
import { adminRoutes } from './routes/admin.js'
import { desktopRoutes } from './routes/desktop.js'
import { dshRoutes } from './routes/dsh.js'
import { pluginRoutes } from './routes/plugins.js'
import { domainRoutes } from './routes/domain.js'
import { MasterCredentialsResolver, redactSensitiveObject } from '../supervisor/master-credentials.js'
import { LlmLoopbackServer } from '../gateway/llm-loopback-server.js'

declare module 'fastify' {
  interface FastifyInstance {
    db: DbAdapter
    config: ServerConfig
    supervisor: Spawner
    userFs: UserFs
    identity: IdentitySigner
    centralRoutingStore: CentralRoutingStore
    masterCredentials: MasterCredentialsResolver
    llmGateway: LlmLoopbackServer
  }
  interface FastifyRequest {
    user: PublicUser | null
  }
}

/**
 * Peers whose `X-Forwarded-For` is believed.
 *
 * The production edge is the Cloudflare tunnel, which connects to the
 * orchestrator over loopback; anything else reaching the port directly is a
 * client that must not be able to name its own address. Deployments behind
 * another proxy add it through `DSH_SERVER_LOGIN_TRUSTED_PROXIES`.
 */
export const TRUSTED_PROXY_PEERS: readonly string[] = ['127.0.0.1', '::1']

/**
 * Content-Security-Policy for pages this process serves itself (the launching
 * page and error pages).
 *
 * `unsafe-inline` covers the inline reload script of the launching page and
 * `unsafe-eval` the JSON hydration some static pages rely on; the tenant DSH is
 * a separate origin and keeps its own policy.
 */
export const ORCHESTRATOR_CSP = [
  "default-src 'self'",
  // Cloudflare Web Analytics injects its beacon into pages served through the
  // edge; allow that script and its reporting endpoint only.
  "script-src 'self' 'unsafe-inline' 'unsafe-eval' https://static.cloudflareinsights.com",
  "style-src 'self' 'unsafe-inline'",
  "img-src 'self' data: blob: https:",
  "font-src 'self' data:",
  "connect-src 'self' https://cloudflareinsights.com",
  "frame-ancestors 'none'",
  "base-uri 'self'",
  "form-action 'self'",
].join('; ')

/**
 * Build the `trustProxy` list for a deployment.
 *
 * Loopback is always trusted (the tunnel/edge runs on this host); additional
 * peers come from `DSH_SERVER_LOGIN_TRUSTED_PROXIES` as a comma-separated list.
 *
 * @param config - resolved server configuration.
 * @returns the peers Fastify may read `X-Forwarded-For` from.
 */
export function trustedProxyPeers(config: Pick<ServerConfig, 'trustedProxyCidrs'>): readonly string[] {
  return [...TRUSTED_PROXY_PEERS, ...config.trustedProxyCidrs]
}

const webRoot = join(dirname(fileURLToPath(import.meta.url)), '../../web')

/**
 * Build a fully-wired Fastify instance. Does not call `listen`; the caller owns
 * bind + shutdown.
 * @param config - resolved runtime configuration.
 */
export async function buildServer(config: ServerConfig): Promise<FastifyInstance> {
  const identity = createIdentitySigner(config.dataRoot)
  config.identityPublicKey = identity.publicKey
  const db = await createDbAdapter(config)
  // Every tenant runs on the platform's LLM credential. The personal key a user saved
  // is no longer decrypted or injected, so it cannot shadow the platform key.
  const resolveApiKey = async (_userId: string): Promise<string | null> => platformApiKey(process.env)
  const resolveUid = async (userId: string): Promise<number> => {
    const user = await db.findUserById(userId)
    return user?.uid ?? hashUid(userId, config.baseUid)
  }
  const supervisor: Spawner =
    config.deployMode === 'k8s'
      ? new K8sSpawner(config, db, resolveApiKey, resolveUid)
      : new LocalSpawner(config, resolveApiKey, resolveUid, db)
  const userFs = createUserFs(config, (userId) => supervisor.ensureFileService(userId))

  // The loopback gateway is the only path a common tenant uses to reach a
  // provider, so no tenant vault may keep a master key. Sweeping at boot makes
  // the cleanup durable for tenants provisioned before the gateway existed;
  // the master account's own vault is preserved.
  if (config.deployMode === 'local') {
    const inspected = await sanitizeAllTenantCredentials({
      db,
      dataRoot: config.dataRoot,
      masterUsername: config.masterTenantUsername,
    })
    process.stdout.write(`[credentials] tenant vaults checked for master keys: ${inspected}\n`)
  }

  const app = Fastify({
    logger: {
      level: config.logLevel,
      formatters: {
        log(object) {
          return redactSensitiveObject(object)
        },
      },
    },
    // Only the edge in front of this process may set `X-Forwarded-For`.
    // `true` would make every client able to choose its own rate-limit and
    // audit address, so the trusted peers are named explicitly and are the
    // loopback proxy (cloudflared/tunnel) plus `config.trustedProxyCidrs`.
    trustProxy: [...trustedProxyPeers(config)],
    bodyLimit: config.maxUploadBytes,
  })

  app.decorate('db', db)
  app.decorate('config', config)
  app.decorate('supervisor', supervisor)
  app.decorate('userFs', userFs)
  app.decorate('identity', identity)

  // Centralized LLM routing store: reads the Admin's Settings > Models policy
  // from Supabase public.platform_model_routing on boot with disk/memory fallback.
  // Use the service_role key to bypass RLS on the routing table.
  let sbClient: SupabaseClient | null = null
  if (config.supabaseUrl && config.supabaseServiceRoleKey) {
    try {
      sbClient = createClient(config.supabaseUrl, config.supabaseServiceRoleKey)
    } catch (err) {
      app.log.warn(`[server] Failed to initialize Supabase client for LLM routing: ${String(err)}`)
    }
  }
  const centralRoutingStore = new CentralRoutingStore({
    supabaseClient: sbClient,
    cacheDir: config.dataRoot,
    logger: app.log,
  })
  await centralRoutingStore.loadOnBoot()
  // M-6: a running gateway must adopt an Admin routing change. Realtime makes
  // it immediate; the poll is the backstop when the publication is off.
  centralRoutingStore.subscribeToChanges()
  centralRoutingStore.startPolling()
  app.decorate('centralRoutingStore', centralRoutingStore)

  const masterCredentials = new MasterCredentialsResolver({
    db,
    dataRoot: config.dataRoot,
    masterUsername: config.masterTenantUsername,
    logger: app.log,
  })
  // Provider routes come from the same Settings > Models surface as the routing
  // policy: the platform provider rows plus the Admin's live profile patch.
  const providerCatalog = new ProviderCatalog({
    supabaseClient: sbClient,
    patchPath: () => masterCredentials.getAdminProfilePatchPath(),
    logger: app.log,
  })
  const llmGateway = new LlmLoopbackServer({
    config,
    db,
    centralRoutingStore,
    masterCredentials,
    providerCatalog,
    logger: app.log,
  })
  app.decorate('masterCredentials', masterCredentials)
  app.decorate('llmGateway', llmGateway)

  app.decorateRequest('user', null)

  // Mutating requests must prove a platform origin because the session cookie
  // is SameSite=None across tenant subdomains. Registered before the proxy hook
  // so mutations forwarded to a tenant DSH are covered too.
  await csrfGuard(app)

  // Reverse proxy (subdomain + legacy subpath). Registered before the route
  // groups so its onRequest hook intercepts per-user subdomain traffic.
  await registerDshProxy(app)

  // Security headers for this process's own responses. The proxied tenant DSH
  // sends its own; these cover HTML and JSON from the orchestrator itself.
  app.addHook('onSend', async (_request, reply, payload) => {
    reply.header('x-content-type-options', 'nosniff')
    reply.header('x-frame-options', 'DENY')
    reply.header('referrer-policy', 'strict-origin-when-cross-origin')
    reply.header('strict-transport-security', 'max-age=31536000; includeSubDomains')
    reply.header('content-security-policy', ORCHESTRATOR_CSP)
    return payload
  })

  app.addHook('onClose', async () => {
    centralRoutingStore.stopPolling()
    await centralRoutingStore.unsubscribe()
    if (llmGateway.isRunning()) {
      await llmGateway.stop()
    }
    await supervisor.teardown()
    await db.close()
  })

  // Rate limiting first so auth/admin surfaces are covered by default.
  await app.register(rateLimit)

  // Domain-specific route groups (API).
  await app.register(authRoutes)
  await app.register(adminRoutes)
  await app.register(desktopRoutes)
  await app.register(dshRoutes)
  await app.register(pluginRoutes)
  await app.register(domainRoutes)

  // Static placeholder SPA last, so exact API routes take precedence over the
  // wildcard static handler.
  await app.register(fastifyStatic, {
    root: webRoot,
    prefix: '/',
    wildcard: true,
    index: ['index.html'],
  })

  return app
}
