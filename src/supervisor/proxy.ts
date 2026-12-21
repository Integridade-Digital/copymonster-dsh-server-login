import { hashUid } from '../isolation.js'
import { readFileSync } from 'node:fs'
import { fileURLToPath } from 'node:url'
import { dirname, join } from 'node:path'
/**
 * Reverse proxy from the orchestrator to a running per-user DSH.
 *
 * Two entry points:
 * - subpath `/u/:slug/dsh/*` (authenticated, legacy), and
 * - per-user subdomain `<username>.<baseDomain>` (HTTP + WebSocket). The DSH's
 *   absolute-path SPA requires the subdomain form: its `/assets/*` and `/api/*`
 *   resolve against the host root, which only works when each DSH owns a host.
 * @module dsh-server-login/supervisor/proxy
 */

import type { FastifyInstance, FastifyReply, FastifyRequest } from 'fastify'
import { Agent, request as httpRequest, type IncomingHttpHeaders, type IncomingMessage } from 'node:http'
import { connect } from 'node:net'
import { requireAuth, resolveSessionClaims, resolveSessionUser } from '../web/middleware/authn.js'
import type { SessionClaims } from '../web/session-cookie.js'
import type { User } from '../db/types.js'
import { IDENTITY_TTL_MS } from '../identity.js'
import { ProvisioningConflict, type Endpoint, type TenantState } from './spawner.js'
import { renderPatch } from './patch.js'

const upstreamAgent = new Agent({ keepAlive: true, maxSockets: 32 })
const UPSTREAM_HEADERS_TIMEOUT_MS = 30_000

// Headers the DSH's browser-trust fence must NOT see from the browser, so the
// proxied request looks like a clean loopback client (its Host is overridden to
// loopback; a mismatched Origin would otherwise 403).
const STRIP_HEADERS = new Set([
  'origin',
  'referer',
  'sec-fetch-site',
  'sec-fetch-mode',
  'sec-fetch-dest',
  'sec-fetch-user',
  'x-forwarded-for',
  'x-forwarded-host',
  'x-forwarded-proto',
  // Never let a browser supply the identity the proxy signs itself.
  'x-dsh-identity',
])

export function buildUpstreamHeaders(
  headers: IncomingHttpHeaders,
  port: number,
  publicHost?: string,
  identity?: string,
): Record<string, string | string[]> {
  const out: Record<string, string | string[]> = {}
  for (const [key, value] of Object.entries(headers)) {
    if (value === undefined || STRIP_HEADERS.has(key.toLowerCase())) continue
    out[key] = value as string | string[]
  }
  // Keep Host loopback: DSH's /api trust fence requires the Host to be loopback
  // or a `--trusted-host` authority — a real domain would 403 every /api call.
  // DSH's absolute URLs are rewritten to the real origin in proxyHttp below.
  out.host = `127.0.0.1:${port}`
  if (publicHost !== undefined) {
    // Never reflect client-supplied forwarding headers. `publicHost` is built
    // from the authenticated user's canonical slug and configured base domain.
    out['x-forwarded-host'] = publicHost
    out['x-forwarded-proto'] = 'https'
  }
  if (identity !== undefined) out['x-dsh-identity'] = identity
  return out
}

/** Extract `<slug>` from `<slug>.<baseDomain>`, or null when not a match. */
export function parseSubdomain(host: string | undefined, baseDomain: string): string | null {
  if (host === undefined || baseDomain === '') return null
  const name = host.split(':')[0] ?? ''
  if (name === baseDomain) return null
  if (name.endsWith('.' + baseDomain)) {
    const slug = name.slice(0, -(baseDomain.length + 1))
    return slug !== '' ? slug.toLowerCase() : null
  }
  return null
}

/** The per-user subdomain for a username, or null when `baseDomain` is unset. */
export function subdomainForUser(baseDomain: string, username: string): string | null {
  return baseDomain === '' ? null : `${username.toLowerCase()}.${baseDomain}`
}

/** The tenant's browser-facing origin, or undefined when subdomains are off. */
export function publicOriginForUser(baseDomain: string, username: string): string | undefined {
  const host = subdomainForUser(baseDomain, username)
  return host === null ? undefined : `https://${host}`
}

/** The browser-facing origin (`<scheme>://<host>`) this request reached us with,
 * used to rewrite DSH's loopback absolute URLs back to the real domain. */
function realOrigin(headers: IncomingHttpHeaders): string | undefined {
  const host = clientHost(headers)
  if (host === undefined) return undefined
  const proto = headers['x-forwarded-proto']
  const scheme = typeof proto === 'string' && proto !== '' ? proto : 'https'
  return `${scheme}://${host}`
}

/** A subdomain resolution: a tunnelable endpoint, an error to return, or null (not a subdomain). */
type SubdomainAccess =
  | { endpoint: Endpoint; userId: string; publicHost: string; identity: string }
  | {
      error: string
      code: number
      /** Tenant that owns the subdomain, when the lookup got that far. */
      userId?: string
      username?: string
      /** Lifecycle of that tenant's instance: stopped, starting, running, failed. */
      state?: TenantState
      /** Last launch failure, when the state is `failed`. */
      lastError?: string
    }
  | null

/**
 * Sign the caller identity the tenant verifies, or undefined when the session
 * predates the handshake and the caller must sign in again.
 * @param app - server carrying the signing key.
 * @param claims - verified session claims.
 * @returns the signed identity header value.
 */
function signIdentity(app: FastifyInstance, claims: SessionClaims | undefined): string | undefined {
  if (claims === undefined || claims.t === undefined || claims.r === undefined) return undefined
  const now = Date.now()
  return app.identity.sign({
    sub: claims.s ?? claims.u,
    tenant: claims.t,
    role: claims.r,
    isAdmin: claims.a === true,
    iat: now,
    exp: now + IDENTITY_TTL_MS,
  })
}

/**
 * The client-facing host, preferring `X-Forwarded-Host`. The control plane sits
 * behind an edge proxy (Tencent nginx) that hides the real Host to sidestep the
 * cloud provider's ICP check (docs/k8s-deploy.md §7.4); the real domain arrives
 * here. The subdomain auth check still validates the cookie against the slug, so
 * a spoofed forwarded host cannot reach another user's DSH.
 */
function clientHost(headers: IncomingHttpHeaders): string | undefined {
  const fwd = headers['x-forwarded-host']
  if (typeof fwd === 'string' && fwd !== '') return fwd
  if (Array.isArray(fwd) && fwd[0] !== '') return fwd[0]
  return headers.host
}

/**
 * Resolve a subdomain Host to a DSH port, authenticating the caller: the session
 * cookie must belong to a non-disabled user whose username matches the subdomain.
 */
async function resolveSubdomainAccess(
  app: FastifyInstance,
  host: string | undefined,
  cookieHeader: string | undefined,
): Promise<SubdomainAccess> {
  const slug = parseSubdomain(host, app.config.baseDomain)
  if (slug === null) return null
  const target = await app.db.findUserBySlug(slug)
  if (target === undefined) return { error: 'unknown_user', code: 404 }
  const user = await resolveSessionUser(app, cookieHeader)
  if (user === undefined) {
    return { error: 'unauthorized', code: 401 }
  }
  if (user.username.toLowerCase() !== slug) {
    return { error: 'forbidden', code: 403 }
  }
  const identity = signIdentity(app, resolveSessionClaims(app, cookieHeader))
  if (identity === undefined) {
    // A session issued before the identity handshake cannot be signed; the
    // caller signs in again rather than falling back to the local owner.
    return { error: 'reauthentication-required', code: 401 }
  }
  const endpoint = await app.supervisor.endpointFor(user.id)
  if (endpoint === undefined) {
    const lifecycle = await app.supervisor.lifecycle?.(user.id)
    return {
      error: 'not_running',
      code: 404,
      userId: user.id,
      username: user.username,
      state: lifecycle?.state ?? 'stopped',
      lastError: lifecycle?.lastError,
    }
  }
  return { endpoint, userId: user.id, publicHost: `${slug}.${app.config.baseDomain}`, identity }
}

function proxyHttp(
  request: FastifyRequest,
  reply: FastifyReply,
  endpoint: Endpoint,
  targetPath: string,
  rewritePrefix?: string,
  rewriteLoopbackLocation = false,
  publicHost?: string,
  identity?: string,
): void {
  reply.hijack()
  const replayable = (request.method === 'GET' || request.method === 'HEAD')
    && request.headers['transfer-encoding'] === undefined
    && (request.headers['content-length'] === undefined || request.headers['content-length'] === '0')
  const attempt = (retry: boolean): void => {
    const upstream = httpRequest(
      {
        host: endpoint.host,
        port: endpoint.port,
        path: targetPath,
        method: request.method,
        // Retry with a fresh socket (no keep-alive) so it re-resolves the
        // Headless Service DNS; the first attempt may reuse a keep-alive socket
        // bound to a since-rebuilt Pod IP (docs/k8s.md §5.4).
        agent: retry ? false : upstreamAgent,
        // Host header stays loopback for the DSH trust fence; the TCP target host
        // is endpoint.host above. k8s mode overrides the header port separately.
        headers: buildUpstreamHeaders(request.headers, endpoint.port, publicHost, identity),
      },
      (upRes: IncomingMessage) => {
        clearTimeout(deadline)
        upRes.on('error', () => reply.raw.destroy())
        const headers = { ...upRes.headers }
        const location = upRes.headers.location
        if (
          rewritePrefix !== undefined &&
          typeof location === 'string' &&
          location.startsWith('/') &&
          !location.startsWith('//') &&
          !location.startsWith(rewritePrefix)
        ) {
          headers.location = rewritePrefix + location
        }
        // local mode only: DSH builds absolute URLs from the loopback Host we
        // forward; rewrite any 127.0.0.1 Location to the real origin so the
        // browser doesn't jump to the user's own machine. k8s mode keeps its
        // verified behavior (no rewrite).
        if (
          rewriteLoopbackLocation &&
          typeof location === 'string' &&
          realOrigin(request.headers) !== undefined
        ) {
          headers.location = location.replace(/^https?:\/\/127\.0\.0\.1(:\d+)?/, realOrigin(request.headers)!)
        }
        reply.raw.writeHead(upRes.statusCode ?? 502, headers)
        upRes.pipe(reply.raw)
      },
    )
    const cancel = (): void => {
      clearTimeout(deadline)
      upstream.destroy()
    }
    const deadline = setTimeout(() => {
      request.log.warn({ upstreamPort: endpoint.port }, 'DSH upstream response headers timed out')
      reply.raw.writeHead(504, { 'content-type': 'application/json' })
      reply.raw.end(JSON.stringify({ error: 'dsh_upstream_timeout' }))
      cancel()
    }, UPSTREAM_HEADERS_TIMEOUT_MS)
    reply.raw.once('close', cancel)
    upstream.once('close', () => reply.raw.off('close', cancel))
    upstream.on('error', (err: NodeJS.ErrnoException) => {
      clearTimeout(deadline)
      if (reply.raw.destroyed || reply.raw.writableEnded) return
      if (!reply.raw.headersSent && replayable && !retry && upstream.reusedSocket && err.code === 'ECONNRESET') {
        reply.raw.off('close', cancel)
        attempt(true)
        return
      }
      if (reply.raw.headersSent) {
        reply.raw.destroy()
        return
      }
      reply.raw.writeHead(503, { 'content-type': 'text/html; charset=utf-8', 'retry-after': '2' })
      reply.raw.end(getLaunchingHtml())
    })
    if (replayable) upstream.end()
    else request.raw.pipe(upstream)
  }
  attempt(false)
}


/** Query parameter the failure page uses to request a fresh launch. */
const RETRY_PARAM = 'cm_retry'
/** Minimum gap between retries of one tenant, so a held key cannot loop provisioning. */
const RETRY_COOLDOWN_MS = 10_000
const lastRetryAt = new Map<string, number>()

/**
 * Whether a request on a failed tenant asks for a new launch and may have one.
 * @param url - raw request URL.
 * @param userId - tenant asking.
 * @param now - current time in ms.
 * @returns true when a relaunch should start.
 */
export function shouldRetryLaunch(url: string | undefined, userId: string, now = Date.now()): boolean {
  const query = (url ?? '').split('?')[1] ?? ''
  if (new URLSearchParams(query).get(RETRY_PARAM) !== '1') return false
  const previous = lastRetryAt.get(userId)
  if (previous !== undefined && now - previous < RETRY_COOLDOWN_MS) return false
  lastRetryAt.set(userId, now)
  return true
}

const launchingHtmlPath = join(dirname(fileURLToPath(import.meta.url)), '../../web/launching.html')
let cachedLaunchingHtml = ''
/**
 * Page shown when the tenant's last launch was refused.
 *
 * Names the state and offers a retry; the reason shown to the browser is the
 * stable category, never host paths or another tenant's identifiers.
 * @param lastError - stable category recorded by the supervisor.
 * @returns the HTML body.
 */
function getFailureHtml(lastError: string | undefined): string {
  const reason = lastError === undefined || lastError === ''
    ? 'unknown'
    : lastError.replace(/[<>&"']/g, '')
  // The retry asks for a fresh launch; a plain reload would only show the
  // recorded failure again.
  const retry = `<button type="button" onclick="location.replace('/?${RETRY_PARAM}=1')">Tentar novamente</button>`
  return `<!doctype html><html lang="pt"><head><meta charset="utf-8">`
    + `<meta name="viewport" content="width=device-width,initial-scale=1">`
    + `<title>Workspace indisponível</title></head><body>`
    + `<h1>Não foi possível iniciar o seu workspace</h1>`
    + `<p>A preparação desta conta falhou. A equipa já tem o registo do erro e vai verificar.</p>`
    + `<p><code>${reason}</code></p>${retry}</body></html>`
}

function getLaunchingHtml(): string {
  if (!cachedLaunchingHtml) {
    try {
      cachedLaunchingHtml = readFileSync(launchingHtmlPath, 'utf8')
    } catch {
      cachedLaunchingHtml = '<html><body><h1>Iniciando CopyMonster...</h1><script>setTimeout(() => location.reload(), 2000)</script></body></html>'
    }
  }
  return cachedLaunchingHtml
}

/**
 * Root-level files the SPA shell loads beside its hashed build output.
 *
 * `/brand.png`, `/favicon.ico`, and `/manifest.webmanifest` are also present in
 * the orchestrator's own `web/` root, so they keep being served from there.
 */
const PUBLIC_ASSET_PATHS: ReadonlySet<string> = new Set([
  '/brand.png',
  '/brand-text.png',
  '/brand-text-black.png',
  '/favicon.ico',
  '/favicon.png',
  '/favicon.svg',
  '/favicon-dark.svg',
  '/apple-touch-icon.png',
  '/auth-image.jpg',
  '/manifest.webmanifest',
])

/**
 * Whether the request targets tenant build output rather than tenant data.
 *
 * `/assets/*` filenames are content-hashed and every tenant serves the same
 * files, so answering them never discloses another user's data.
 * @param pathname - request path without the query string.
 * @param method - HTTP method.
 * @returns true when the path is a public build asset.
 */
function isBuildAsset(pathname: string, method: string): boolean {
  if (method !== 'GET' && method !== 'HEAD') return false
  return pathname.startsWith('/assets/') || PUBLIC_ASSET_PATHS.has(pathname)
}

/**
 * Provision the tenant's root and start its DSH.
 *
 * The spawn runs without blocking the caller; a failure is logged with the
 * tenant, the expected and actual identity, and the reason, never with tenant
 * data.
 * @param app - server carrying the supervisor and per-user filesystem.
 * @param user - tenant to start.
 */
async function launchTenant(app: FastifyInstance, user: User): Promise<void> {
  const uid = user.uid ?? hashUid(user.id, app.config.baseUid)
  await app.userFs.initUserRoot(user.id, uid, publicOriginForUser(app.config.baseDomain, user.username), { isAdmin: user.role === 'admin' || user.username === app.config.masterTenantUsername })
  const folderAbs = app.userFs.resolvePath(user.id, '')
  void app.supervisor.launch(
    user.id,
    folderAbs,
    app.config.enablePatch ? renderPatch([]) : undefined,
  ).catch((err: unknown) => {
    app.log.error({
      tenant: user.username,
      userId: user.id,
      expectedUid: uid,
      actualUid: err instanceof ProvisioningConflict ? err.actual : undefined,
      reason: err instanceof Error ? err.name : 'Error',
    }, '[dsh-proxy] auto-launch failed')
  })
}

/**
 * Serve a build asset for the subdomain's tenant without a session.
 *
 * A browser holding a page whose cookie expired, or whose tenant is restarting,
 * would otherwise receive `{"error":"unauthorized"}` or `{"error":"not_running"}`
 * for its own stylesheets and scripts — JSON where the page expects CSS or JS.
 * @param app - server carrying the supervisor and database.
 * @param request - incoming asset request.
 * @param reply - reply for the asset.
 * @returns true when the request was answered here.
 */
async function serveBuildAsset(
  app: FastifyInstance,
  request: FastifyRequest,
  reply: FastifyReply,
): Promise<boolean> {
  const slug = parseSubdomain(clientHost(request.headers), app.config.baseDomain)
  if (slug === null) return false
  const user = await app.db.findUserBySlug(slug)
  if (user === undefined) {
    // The edge caches `/assets/*.js|css` by extension for hours, so an error
    // here must never become a cacheable answer for a later valid request.
    reply.header('cache-control', 'no-store').code(404).send({ error: 'unknown_user' })
    return true
  }
  const endpoint = await app.supervisor.endpointFor(user.id)
  if (endpoint !== undefined) {
    proxyHttp(request, reply, endpoint, request.raw.url ?? '/')
    return true
  }
  // The shell is already open in this browser and only the tenant is missing:
  // start it and tell the browser to retry instead of failing the asset.
  const lifecycle = await app.supervisor.lifecycle?.(user.id)
  if (lifecycle?.state !== 'failed') await launchTenant(app, user)
  reply.header('cache-control', 'no-store').header('retry-after', '2').code(503)
    .type('text/plain; charset=utf-8').send('')
  return true
}

export async function registerDshProxy(app: FastifyInstance): Promise<void> {
  // Legacy authenticated subpath proxy.
  app.all('/u/:slug/dsh/*', { preHandler: requireAuth }, async (request, reply) => {
    const slug = (request.params as { slug: string }).slug
    if (request.user === null || request.user.id !== slug) {
      reply.code(403).send({ error: 'forbidden' })
      return
    }
    const endpoint = await app.supervisor.endpointFor(slug)
    if (endpoint === undefined) {
      reply.code(404).send({ error: 'not_running' })
      return
    }
    const prefix = `/u/${slug}/dsh`
    const rawUrl = request.raw.url ?? '/'
    const targetPath = rawUrl.startsWith(prefix) ? rawUrl.slice(prefix.length) || '/' : rawUrl
    const identity = signIdentity(app, resolveSessionClaims(app, request.headers.cookie))
    if (identity === undefined) {
      reply.code(401).send({ error: 'reauthentication-required' })
      return
    }
    proxyHttp(request, reply, endpoint, targetPath, prefix, app.config.deployMode === 'local', undefined, identity)
  })

  // Per-user subdomain: HTTP (intercept before normal routing).
  app.addHook('onRequest', async (request, reply) => {
    // The SSO exchange is an orchestrator route, not tenant traffic: a caller
    // without a session cookie must reach it before the proxy's auth check.
    if ((request.raw.url ?? '').split('?')[0] === '/api/auth/session-token') return

    // Bypass /api/dsh/* routes - let the orchestrator handle them directly
    // to avoid proxy forwarding issues when the DSH is starting/crashed.
    if (request.raw.url?.startsWith('/api/dsh/')) return

    // Public assets (logo, favicon, manifest) must be served even when DSH is
    // not running. Let them fall through to the static file handler.
    const pathname = (request.raw.url ?? '').split('?')[0]
    const publicAssets = ['/brand.png', '/favicon.ico', '/manifest.webmanifest']
    if (publicAssets.includes(pathname)) return

    // Hashed build output is public and identical for every tenant. Proxy it
    // before the session check so an expired cookie or a restarting tenant
    // cannot answer a script or stylesheet request with JSON.
    if (isBuildAsset(pathname, request.method) && await serveBuildAsset(app, request, reply)) return

    const access = await resolveSubdomainAccess(app, clientHost(request.headers), request.headers.cookie)
    if (access === null) return
    if ('error' in access) {
      // A browser asking for a page, rather than an API client asking for JSON.
      const wantsHtml = request.method === 'GET'
        && ((request.headers.accept ?? '').includes('text/html') || request.raw.url === '/' || request.raw.url === '')

      if (access.error === 'not_running' && access.state === 'failed' && wantsHtml
        && access.userId !== undefined && shouldRetryLaunch(request.raw.url, access.userId)) {
        // "Tentar novamente": start a new attempt (which clears the recorded
        // failure) once the operator fixed the cause, then show the launching page.
        const user = await app.db.findUserById(access.userId)
        if (user !== undefined) {
          await launchTenant(app, user)
          // Back to the clean URL, so the launching page's reloads never ask
          // for another attempt.
          reply.header('cache-control', 'no-store').redirect('/', 303)
          return
        }
      }

      if (access.error === 'not_running' && access.state === 'failed' && wantsHtml) {
        // The last launch was refused (for example, the Linux account belongs to
        // another uid). Serving the launching page again would spin forever;
        // report the state and let the operator retry.
        reply.header('cache-control', 'no-store').type('text/html; charset=utf-8').code(503)
          .send(getFailureHtml(access.lastError))
        return
      }

      if (access.error === 'not_running' && access.state === 'starting' && wantsHtml) {
        reply.header('cache-control', 'no-store').type('text/html; charset=utf-8').send(getLaunchingHtml())
        return
      }

      if (access.error === 'not_running' && request.method === 'GET' && ((request.headers.accept ?? '').includes('text/html') || request.raw.url === '/' || request.raw.url === '')) {
        const slug = parseSubdomain(clientHost(request.headers), app.config.baseDomain)
        if (slug) {
          const user = await app.db.findUserBySlug(slug)
          if (user) {
            await launchTenant(app, user)
            reply.header('cache-control', 'no-store').type('text/html; charset=utf-8').send(getLaunchingHtml())
            return
          }
        }
      }
      if ((access.error === 'unauthorized' || access.error === 'unknown_user') && wantsHtml) {
        // A first visit — a bookmark, an e-mail link, a shared URL — arrives
        // before the SSO exchange created the local user and set the cookie.
        // JSON here reads as a broken subdomain; send the browser to sign in,
        // which is what creates the tenant on the way back.
        reply.header('cache-control', 'no-store').redirect(app.config.mainAppUrl, 302)
        return
      }

      if (access.error === 'reauthentication-required' && request.method === 'GET'
        && ((request.headers.accept ?? '').includes('text/html') || request.raw.url === '/' || request.raw.url === '')) {
        // A session issued before the identity handshake cannot be signed;
        // send the browser to the main app to sign in again.
        reply.header('cache-control', 'no-store').redirect(app.config.mainAppUrl, 302)
        return
      }
      reply.code(access.code).send({ error: access.error })
      return
    }
    proxyHttp(request, reply, access.endpoint, request.raw.url ?? '/', undefined, app.config.deployMode === 'local', access.publicHost, access.identity)
  })

  // Per-user subdomain: WebSocket upgrade tunnel. Auth is async (DB lookup), so
  // the raw `upgrade` callback defers to an async IIFE before deciding to tunnel.
  app.server.on('upgrade', (req, socket, head) => {
    void (async () => {
      const access = await resolveSubdomainAccess(app, clientHost(req.headers), req.headers.cookie)
      if (access === null || 'error' in access) {
        socket.destroy()
        return
      }
      const upstream = connect({ host: access.endpoint.host, port: access.endpoint.port })
      if (app.supervisor.registerWebSocket) app.supervisor.registerWebSocket(access.userId, upstream)
      upstream.on('connect', () => {
        const lines = [`${req.method} ${req.url} HTTP/${req.httpVersion}`]
        for (let i = 0; i < req.rawHeaders.length; i += 2) {
          const name = (req.rawHeaders[i] ?? '').toLowerCase()
          if (name === 'host' || STRIP_HEADERS.has(name)) continue
          lines.push(`${req.rawHeaders[i]}: ${req.rawHeaders[i + 1]}`)
        }
        lines.push(`Host: 127.0.0.1:${access.endpoint.port}`)
        lines.push(`X-Forwarded-Host: ${access.publicHost}`)
        lines.push('X-Forwarded-Proto: https')
        lines.push(`X-Dsh-Identity: ${access.identity}`)
        upstream.write(lines.join('\r\n') + '\r\n\r\n')
        if (head !== undefined && head.length > 0) upstream.write(head)
        socket.pipe(upstream)
        upstream.pipe(socket)
      })
      upstream.on('error', () => socket.destroy())
      socket.on('error', () => upstream.destroy())
    })()
  })
}
