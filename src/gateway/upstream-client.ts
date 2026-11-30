/**
 * Sanitize error messages returned from upstream LLM providers so that
 * no URLs, keys, provider names, or backend details are ever disclosed to tenants.
 */
export function sanitizeUpstreamErrorMessage(raw: string, status: number): string {
  if (status === 429) {
    return "Limite de requisições excedido temporariamente. Por favor, aguarde alguns instantes e tente novamente."
  }
  if (status === 401 || status === 403) {
    return "Falha de autenticação com o modelo de inteligência artificial. Contate o administrador da plataforma."
  }
  if (status === 402) {
    return "Cota de utilização do serviço de IA temporariamente indisponível. Contate o administrador."
  }
  if (status >= 500 && status <= 504) {
    return "O serviço de IA está temporariamente indisponível. Tente novamente em instantes."
  }
  const lower = (raw || "").toLowerCase()
  if (lower.includes("rate limit") || lower.includes("too many requests")) {
    return "Limite de requisições excedido temporariamente. Por favor, aguarde alguns instantes e tente novamente."
  }
  if (lower.includes("credit") || lower.includes("quota") || lower.includes("balance") || lower.includes("billing")) {
    return "Cota de utilização do serviço de IA temporariamente indisponível. Contate o administrador."
  }
  if (lower.includes("api key") || lower.includes("auth") || lower.includes("unauthorized")) {
    return "Falha de autenticação com o modelo de inteligência artificial. Contate o administrador da plataforma."
  }
  return "Ocorreu um erro temporário no processamento do modelo. Tente novamente."
}

/**
 * Upstream LLM dispatcher: forwards inference requests to the provider and
 * model the Admin selected in Settings > Models, with SSE streaming and
 * pre-chunk failover. No provider, endpoint, or model is built into this module.
 * @module dsh-server-login/gateway/upstream-client
 */

import { Readable } from 'node:stream'
import type { CentralRoutingStore } from '../config/llm-central-store.js'
import {
  type ProviderEndpoint,
  chatCompletionsUrl,
  ProviderCatalog,
} from '../config/provider-catalog.js'
import { MasterCredentialsResolver, redactApiKey, redactSensitiveString } from '../supervisor/master-credentials.js'

export interface ChatMessage {
  role: string
  content: string | unknown
  name?: string
  [key: string]: unknown
}

export interface ChatCompletionRequest {
  model: string
  messages: ChatMessage[]
  stream?: boolean
  temperature?: number
  top_p?: number
  max_tokens?: number
  stop?: string | string[]
  presence_penalty?: number
  frequency_penalty?: number
  [key: string]: unknown
}

export interface UpstreamClientOptions {
  masterCredentials: MasterCredentialsResolver
  centralRoutingStore: CentralRoutingStore
  providerCatalog: ProviderCatalog
  logger?: {
    info(msg: string, ...args: unknown[]): void
    warn(msg: string, ...args: unknown[]): void
    error(msg: string, ...args: unknown[]): void
  }
}

export type UpstreamResult =
  | { type: 'stream'; status: number; headers: Record<string, string>; stream: Readable }
  | { type: 'json'; status: number; data: unknown }
  | { type: 'error'; status: number; error: { message: string; type?: string; code?: string } }

const FAILOVER_STATUS_CODES = new Set([401, 402, 403, 429, 500, 502, 503, 504])

/** Tenant-safe report for a gateway whose Admin routing is incomplete. */
const CONFIGURATION_ERROR_MESSAGE =
  'O serviço de inteligência artificial não está configurado. Contate o administrador da plataforma.'

export class UpstreamLlmClient {
  private readonly masterCredentials: MasterCredentialsResolver
  private readonly centralRoutingStore: CentralRoutingStore
  private readonly providerCatalog: ProviderCatalog
  private readonly logger?: UpstreamClientOptions['logger']

  constructor(options: UpstreamClientOptions) {
    this.masterCredentials = options.masterCredentials
    this.centralRoutingStore = options.centralRoutingStore
    this.providerCatalog = options.providerCatalog
    this.logger = options.logger ? {
      info: (msg: string, ...args: unknown[]) => options.logger?.info?.(redactSensitiveString(msg), ...args),
      warn: (msg: string, ...args: unknown[]) => options.logger?.warn?.(redactSensitiveString(msg), ...args),
      error: (msg: string, ...args: unknown[]) => options.logger?.error?.(redactSensitiveString(msg), ...args),
    } : undefined
  }

  /**
   * Determine the target provider and model for a request.
   *
   * The Admin's primary route is authoritative. The request's `model` field is
   * the virtual mask alias and never selects an upstream model.
   * @returns the configured primary provider route and model.
   * @throws when the Admin has not configured a complete primary route.
   */
  public resolveTargetRoute(): { provider: string; model: string } {
    const cfg = this.centralRoutingStore.getConfig()
    const primary = cfg.failover.primary
    if (primary.provider === '' || primary.model === '') {
      throw new Error(
        'UpstreamLlmClient: no primary provider configured. Admin must set Settings > Models > Provider routing (primary provider and model).',
      )
    }
    return { provider: primary.provider, model: primary.model }
  }

  /**
   * Resolve the upstream endpoint and credential for one provider route.
   * @param provider - route the Admin selected.
   * @returns the endpoint and its resolved API key, or undefined when either is missing.
   */
  private async resolveRoute(
    provider: string,
  ): Promise<{ endpoint: ProviderEndpoint; key: string } | { endpoint?: ProviderEndpoint; key?: undefined }> {
    const endpoint = await this.providerCatalog.resolve(provider)
    if (endpoint === undefined) {
      this.logger?.warn?.(`[LLM-GATEWAY] No endpoint configured for provider route "${provider}"`)
      return {}
    }
    const key = await this.masterCredentials.resolveKeyForProvider(endpoint.apiKeyEnv ?? provider)
    return { endpoint, key }
  }

  /**
   * Execute an upstream chat completion request with pre-chunk failover.
   * @param body - tenant request; its `model` is replaced by the Admin's route.
   * @param options - abort signal and tenant label for logs.
   * @returns a stream, a JSON response, or a tenant-safe error.
   */
  public async dispatch(
    body: ChatCompletionRequest,
    options?: { signal?: AbortSignal; tenantSlug?: string },
  ): Promise<UpstreamResult> {
    const isStream = body.stream === true
    const cfg = this.centralRoutingStore.getConfig()

    // 1. Determine the Admin's primary route
    let primaryTarget: { provider: string; model: string }
    try {
      primaryTarget = this.resolveTargetRoute()
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err)
      this.logger?.error?.(`[LLM-GATEWAY] ${msg}`)
      return {
        type: 'error',
        status: 503,
        error: { message: CONFIGURATION_ERROR_MESSAGE, type: 'configuration_error' },
      }
    }

    const primaryRoute = await this.resolveRoute(primaryTarget.provider)
    if (primaryRoute.endpoint === undefined) {
      return {
        type: 'error',
        status: 503,
        error: { message: CONFIGURATION_ERROR_MESSAGE, type: 'configuration_error' },
      }
    }
    const primaryKey = primaryRoute.key

    const fallbackSteps = cfg.failover.enabled ? cfg.failover.chain : []
    const hasFailover = fallbackSteps.length > 0

    // Helper to attempt a single upstream call.
    //
    // The timeout covers the wait up to response headers only. For a streaming
    // body the timer is released as soon as the stream is handed to the caller,
    // because a 60 s wall-clock deadline would otherwise abort long SSE
    // generations mid-stream. The returned `releaseTimeout` is that hook.
    const tryCall = async (
      endpoint: ProviderEndpoint,
      model: string,
      key: string,
    ): Promise<{ res?: Response; error?: Error; releaseTimeout?: () => void }> => {
      const url = chatCompletionsUrl(endpoint.baseUrl)
      const headers: Record<string, string> = {
        'Content-Type': 'application/json',
        'Authorization': `Bearer ${key}`,
      }
      const payload = {
        ...body,
        model,
      }

      this.logger?.info?.(
        `[LLM-GATEWAY] Dispatching to ${endpoint.provider} (${model}) with key ${redactApiKey(key)} for tenant ${options?.tenantSlug ?? 'unknown'}`,
      )

      const timeoutController = new AbortController()
      const timer = setTimeout(() => timeoutController.abort(new Error('upstream headers timeout')), 60_000)
      timer.unref()
      const signal = options?.signal
        ? AbortSignal.any([options.signal, timeoutController.signal])
        : timeoutController.signal
      const releaseTimeout = (): void => clearTimeout(timer)

      try {
        const res = await fetch(url, {
          method: 'POST',
          headers,
          body: JSON.stringify(payload),
          signal,
        })
        return { res, releaseTimeout }
      } catch (err) {
        releaseTimeout()
        return { error: err instanceof Error ? err : new Error(String(err)) }
      }
    }

    // 2. Attempt the Admin's primary provider when its credential is available
    let activeRes: Response | undefined
    // Release of the winning attempt's header timeout; streaming bodies keep
    // it alive until the stream is handed off (see `tryCall`).
    let releaseActiveTimeout: (() => void) | undefined

    if (primaryKey) {
      const primaryAttempt = await tryCall(primaryRoute.endpoint, primaryTarget.model, primaryKey)
      if (primaryAttempt.res) {
        activeRes = primaryAttempt.res
        releaseActiveTimeout = primaryAttempt.releaseTimeout
      } else {
        this.logger?.warn?.(
          `[LLM-GATEWAY] Primary call to ${primaryTarget.provider} failed with network error: ${primaryAttempt.error?.message}`,
        )
      }
    } else {
      this.logger?.warn?.(
        `[LLM-GATEWAY] Primary provider ${primaryTarget.provider} has no API key configured`,
      )
    }

    // 3. Pre-chunk failover if primary failed or returned an eligible HTTP error code
    const needsFailover = !activeRes || FAILOVER_STATUS_CODES.has(activeRes.status)

    if (needsFailover && hasFailover) {
      for (const step of fallbackSteps) {
        const fallbackRoute = await this.resolveRoute(step.provider)
        if (fallbackRoute.endpoint === undefined || fallbackRoute.key === undefined) {
          this.logger?.warn?.(
            `[LLM-GATEWAY] Fallback provider ${step.provider} is missing an endpoint or credential`,
          )
          continue
        }

        const primaryStatus = activeRes ? activeRes.status : 'network_error'
        this.logger?.warn?.(
          `[LLM-GATEWAY] Failover triggered: ${primaryTarget.provider} (status: ${primaryStatus}) -> ${step.provider} (${step.model}) for tenant ${options?.tenantSlug ?? 'unknown'}`,
        )

        const fallbackAttempt = await tryCall(fallbackRoute.endpoint, step.model, fallbackRoute.key)
        if (fallbackAttempt.res && fallbackAttempt.res.ok) {
          releaseActiveTimeout?.()
          activeRes = fallbackAttempt.res
          releaseActiveTimeout = fallbackAttempt.releaseTimeout
          break
        }
        if (fallbackAttempt.res && !activeRes) {
          activeRes = fallbackAttempt.res
          releaseActiveTimeout = fallbackAttempt.releaseTimeout
        } else {
          fallbackAttempt.releaseTimeout?.()
        }
      }
    }

    // If still no response obtained
    if (!activeRes) {
      if (primaryKey === undefined) {
        return {
          type: 'error',
          status: 503,
          error: { message: CONFIGURATION_ERROR_MESSAGE, type: 'configuration_error' },
        }
      }
      return {
        type: 'error',
        status: 502,
        error: {
          message: 'Falha ao conectar com o serviço de inteligência artificial. Verifique a chave de API e tente novamente.',
          type: 'upstream_connection_error',
        },
      }
    }

    // If upstream returned an error status (and failover was exhausted or unsuccessful)
    if (!activeRes.ok) {
      let errBody: any
      try {
        errBody = await activeRes.json()
      } catch {
        try {
          errBody = { message: await activeRes.text() }
        } catch {
          errBody = { message: `Upstream provider error (HTTP ${activeRes.status})` }
        }
      }
      releaseActiveTimeout?.()

      const rawErrMsg = errBody?.error?.message || errBody?.message || `Upstream error ${activeRes.status}`
      const errMsg = sanitizeUpstreamErrorMessage(rawErrMsg, activeRes.status)
      return {
        type: 'error',
        status: activeRes.status,
        error: {
          message: errMsg,
          // Never echo the provider's error type/code: providers sometimes
          // include implementation names or internal routing details there.
          type: 'upstream_error',
          code: activeRes.status === 429 ? 'RATE_LIMIT' : (activeRes.status === 402 ? 'QUOTA' : (activeRes.status === 401 || activeRes.status === 403 ? 'AUTH' : undefined)),
        },
      }
    }

    // 4. Handle successful response
    if (isStream) {
      // The header timeout has done its job once the response is streaming;
      // leaving it armed would abort a long generation at 60 s of wall-clock.
      releaseActiveTimeout?.()
      if (!activeRes.body) {
        return {
          type: 'error',
          status: 502,
          error: {
            message: 'Upstream provider returned empty streaming body',
            type: 'empty_stream_error',
          },
        }
      }

      // Convert web ReadableStream to Node.js Readable
      const nodeStream = Readable.fromWeb(activeRes.body as any)
      return {
        type: 'stream',
        status: activeRes.status,
        headers: {
          'Content-Type': 'text/event-stream; charset=utf-8',
          'Cache-Control': 'no-cache',
          'Connection': 'keep-alive',
          'X-Accel-Buffering': 'no',
        },
        stream: nodeStream,
      }
    }

    // Non-streaming JSON response
    try {
      const data = await activeRes.json()
      releaseActiveTimeout?.()
      return {
        type: 'json',
        status: activeRes.status,
        data,
      }
    } catch {
      releaseActiveTimeout?.()
      return {
        type: 'error',
        status: 502,
        error: {
          message: 'Failed to parse JSON response from upstream provider',
          type: 'invalid_json_error',
        },
      }
    }
  }
}
