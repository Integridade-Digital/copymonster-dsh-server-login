/**
 * Provider endpoint catalog for the central LLM gateway.
 *
 * Resolves a provider route chosen by the Admin in Settings > Models to the
 * upstream base URL, API-key reference, and protocol. Two authoritative
 * sources are merged:
 *
 * 1. Supabase `public.llm_providers` rows (`provider_route`, `base_url`,
 *    `api_key_env`, `provider_type`).
 * 2. The Admin tenant's live profile patch (`llm-pi-ai.providers` and any
 *    single-provider plugin row carrying `baseURL`/`apiKeyEnv`).
 *
 * Nothing here names a provider or a model: an unknown route resolves to
 * `undefined` and the caller fails explicitly.
 * @module dsh-server-login/config/provider-catalog
 */

import { existsSync, readFileSync } from 'node:fs'
import { load as loadYaml } from 'js-yaml'
import type { SupabaseClient } from '@supabase/supabase-js'

/** Default time a resolved catalog stays fresh before the next read. */
const DEFAULT_CACHE_TTL_MS = 60_000

/** One provider route the gateway can call. */
export interface ProviderEndpoint {
  /** Provider route the Admin selected (e.g. a `provider_route` value). */
  provider: string
  /** Base URL of the OpenAI-compatible API. */
  baseUrl: string
  /** Credential reference the resolver reads, when the source declares one. */
  apiKeyEnv?: string
  /** Declared provider type, used only to derive a generic key reference. */
  providerType?: string
  /** Declared API protocol, when the source names one. */
  api?: string
}

export interface ProviderCatalogOptions {
  /** Supabase client with access to `llm_providers`. */
  supabaseClient?: SupabaseClient | null
  /** Resolves the Admin profile patch path at read time. */
  patchPath?: () => Promise<string | undefined> | string | undefined
  /** Logger for informative read failures. */
  logger?: {
    info(msg: string, ...args: unknown[]): void
    warn(msg: string, ...args: unknown[]): void
    error(msg: string, ...args: unknown[]): void
  }
  /** Freshness window for the merged catalog. */
  cacheTtlMs?: number
}

/** Normalize a provider route for lookup. */
function normalizeRoute(route: string): string {
  return route.trim().toLowerCase()
}

/** Narrow one decoded YAML value to a plain object. */
function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value)
}

/** Read one non-empty string member, or undefined. */
function stringMember(node: unknown, key: string): string | undefined {
  if (!isRecord(node)) return undefined
  const value = node[key]
  return typeof value === 'string' && value.trim() !== '' ? value.trim() : undefined
}

/** Flatten a patch document's root rows and its `- insert:` groups. */
function patchRows(document: unknown): Record<string, unknown>[] {
  if (!Array.isArray(document)) return []
  const rows: Record<string, unknown>[] = []
  for (const row of document) {
    if (!isRecord(row)) continue
    if (Array.isArray(row.insert)) {
      for (const nested of row.insert) if (isRecord(nested)) rows.push(nested)
      continue
    }
    rows.push(row)
  }
  return rows
}

/**
 * Derive a credential reference from the route and its declared provider type.
 *
 * `openai` is the generic OpenAI-compatible type, so the route itself names the
 * key. A specific type (e.g. a vendor) wins because several routes can share
 * the generic type while owning distinct credentials.
 */
function deriveApiKeyEnv(provider: string, providerType: string | undefined): string {
  const type = providerType?.trim().toLowerCase()
  const source = type !== undefined && type !== '' && type !== 'openai' ? type : provider
  return `${source.toUpperCase().replace(/[^A-Z0-9]/g, '_')}_API_KEY`
}

/** Remove duplicate path separators without changing the origin or query. */
function normalizeBaseUrl(raw: string): string {
  const url = new URL(raw)
  url.pathname = url.pathname.replace(/\/{2,}/g, '/').replace(/\/+$/, '')
  return url.toString().replace(/\/+$/, '')
}

/**
 * Absolute OpenAI-compatible chat completions URL for one base URL.
 * @param baseUrl - provider base URL, with or without the endpoint suffix.
 */
export function chatCompletionsUrl(baseUrl: string): string {
  const base = normalizeBaseUrl(baseUrl)
  return /\/chat\/completions$/.test(base) ? base : `${base}/chat/completions`
}

/**
 * Absolute OpenAI-compatible image generations URL for one base URL.
 * @param baseUrl - provider base URL, with or without the endpoint suffix.
 */
export function imageGenerationsUrl(baseUrl: string): string {
  const base = normalizeBaseUrl(baseUrl)
  return /\/images\/generations$/.test(base) ? base : `${base}/images/generations`
}

/**
 * Merged view of every provider route the Admin can select.
 */
export class ProviderCatalog {
  private readonly supabaseClient?: SupabaseClient | null
  private readonly patchPath?: ProviderCatalogOptions['patchPath']
  private readonly logger?: ProviderCatalogOptions['logger']
  private readonly cacheTtlMs: number
  private entries = new Map<string, ProviderEndpoint>()
  private loadedAt = 0
  private loading?: Promise<void>

  constructor(options: ProviderCatalogOptions = {}) {
    this.supabaseClient = options.supabaseClient
    this.patchPath = options.patchPath
    this.logger = options.logger
    this.cacheTtlMs = options.cacheTtlMs ?? DEFAULT_CACHE_TTL_MS
  }

  /**
   * Resolve one provider route.
   * @param provider - route the Admin selected.
   * @returns the endpoint, or undefined when the route is not in any source.
   */
  public async resolve(provider: string): Promise<ProviderEndpoint | undefined> {
    await this.ensureFresh()
    return this.entries.get(normalizeRoute(provider))
  }

  /** Drop the cached catalog so the next lookup re-reads both sources. */
  public invalidate(): void {
    this.loadedAt = 0
  }

  private async ensureFresh(): Promise<void> {
    if (this.loadedAt !== 0 && Date.now() - this.loadedAt < this.cacheTtlMs) return
    if (this.loading === undefined) {
      this.loading = this.load().finally(() => {
        this.loading = undefined
      })
    }
    await this.loading
  }

  private async load(): Promise<void> {
    const entries = new Map<string, ProviderEndpoint>()

    // Lowest priority: platform provider rows.
    if (this.supabaseClient) {
      try {
        const { data, error } = await this.supabaseClient
          .from('llm_providers')
          .select('name,provider_type,base_url,provider_route,api_key_env,is_active')
        if (error) {
          this.logger?.warn?.(`[ProviderCatalog] llm_providers query failed: ${error.message}`)
        } else if (Array.isArray(data)) {
          for (const row of data) {
            if (!isRecord(row) || row.is_active === false) continue
            const route = stringMember(row, 'provider_route')
            const baseUrl = stringMember(row, 'base_url')
            if (route === undefined || baseUrl === undefined) continue
            const providerType = stringMember(row, 'provider_type')
            entries.set(normalizeRoute(route), {
              provider: route,
              baseUrl,
              apiKeyEnv: stringMember(row, 'api_key_env') ?? deriveApiKeyEnv(route, providerType),
              ...(providerType === undefined ? {} : { providerType }),
            })
          }
        }
      } catch (err) {
        this.logger?.warn?.(`[ProviderCatalog] Failed reading llm_providers: ${String(err)}`)
      }
    }

    // Highest priority: the Admin's live profile patch.
    const patchPath = await this.patchPath?.()
    if (patchPath !== undefined && existsSync(patchPath)) {
      try {
        const document = loadYaml(readFileSync(patchPath, 'utf8'))
        for (const row of patchRows(document)) {
          const config = row.config
          if (!isRecord(config)) continue

          const providers = config.providers
          if (isRecord(providers)) {
            for (const [route, raw] of Object.entries(providers)) {
              if (!isRecord(raw)) continue
              const baseUrl = stringMember(raw, 'baseURL') ?? stringMember(raw, 'baseUrl')
              if (baseUrl === undefined) continue
              const apiKeyEnv = stringMember(raw, 'apiKeyEnv') ?? deriveApiKeyEnv(route, undefined)
              entries.set(normalizeRoute(route), {
                provider: route,
                baseUrl,
                apiKeyEnv,
                ...(stringMember(raw, 'api') === undefined ? {} : { api: stringMember(raw, 'api') }),
              })
            }
          }

          const rowId = stringMember(row, 'id')
          const baseUrl = stringMember(config, 'baseURL') ?? stringMember(config, 'baseUrl')
          if (rowId !== undefined && baseUrl !== undefined) {
            const apiKeyEnv = stringMember(config, 'apiKeyEnv') ?? deriveApiKeyEnv(rowId, undefined)
            entries.set(normalizeRoute(rowId), {
              provider: rowId,
              baseUrl,
              apiKeyEnv,
              ...(stringMember(config, 'api') === undefined ? {} : { api: stringMember(config, 'api') }),
            })
          }
        }
      } catch (err) {
        this.logger?.warn?.(`[ProviderCatalog] Failed reading Admin profile patch ${patchPath}: ${String(err)}`)
      }
    }

    this.entries = entries
    this.loadedAt = Date.now()
  }
}
