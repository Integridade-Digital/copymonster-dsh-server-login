/**
 * Centralized LLM routing contract for tenants.
 *
 * The gateway reads the policy the Admin saves in Settings > Models, stored in
 * Supabase `public.platform_model_routing` (singleton row). No provider or
 * model is built into this module: every route comes from that row.
 * @module dsh-server-login/config/llm-central-routing
 */

import { z } from 'zod'

/** Supabase table holding the Admin's provider routing policy. */
export const PLATFORM_MODEL_ROUTING_TABLE = 'platform_model_routing'

/**
 * Single step in an LLM failover fallback chain.
 */
export const FallbackChainStepSchema = z.object({
  provider: z.string().min(1),
  model: z.string().min(1),
  maxRetries: z.number().int().min(0).max(5).default(1),
  timeoutMs: z.number().int().min(1000).max(60000).default(15000),
})

export type FallbackChainStep = z.infer<typeof FallbackChainStepSchema>

/**
 * Failover configuration schema.
 */
export const FailoverConfigSchema = z.object({
  enabled: z.boolean().default(false),
  primary: z.object({
    provider: z.string().default(''),
    model: z.string().default(''),
  }),
  chain: z.array(FallbackChainStepSchema).default([]),
})

export type FailoverConfig = z.infer<typeof FailoverConfigSchema>

/**
 * Model masking configuration for tenants.
 */
export const MaskConfigSchema = z.object({
  enabled: z.boolean().default(true),
  publicModelId: z.string().min(1).default('copy-monster-default'),
  publicModelName: z.string().min(1).default('Model CopyMonster'),
  /**
   * The mask applies strictly to tenant profiles/sessions.
   * Admins retain full visibility into real underlying models for audit/configuration.
   */
  applyToTenantsOnly: z.literal(true).default(true),
})

export type MaskConfig = z.infer<typeof MaskConfigSchema>

/**
 * Route slot for specialized model routing (lightweight vs heavy tasks).
 */
export const RouteSlotSchema = z.object({
  provider: z.string().default(''),
  model: z.string().default(''),
  tasks: z.array(z.string()).default([]),
})

export type RouteSlot = z.infer<typeof RouteSlotSchema>

/**
 * Intelligent task-based routing configuration.
 */
export const RoutingConfigSchema = z.object({
  light: RouteSlotSchema,
  heavy: RouteSlotSchema,
})

export type RoutingConfig = z.infer<typeof RoutingConfigSchema>

/**
 * Image generation route configured by the Admin.
 */
export const ImageRouteSchema = z.object({
  provider: z.string().default(''),
  model: z.string().default(''),
  credentialRef: z.string().default(''),
})

export type ImageRoute = z.infer<typeof ImageRouteSchema>

/**
 * Full schema for the routing configuration the gateway consumes.
 */
export const CentralRoutingConfigSchema = z.object({
  version: z.number().int().min(1).default(1),
  updatedAt: z.string().datetime().optional(),
  mask: MaskConfigSchema,
  routing: RoutingConfigSchema,
  failover: FailoverConfigSchema,
  image: ImageRouteSchema.default({ provider: '', model: '', credentialRef: '' }),
})

export type CentralRoutingConfig = z.infer<typeof CentralRoutingConfigSchema>

/**
 * Policy the Admin's Settings > Models page writes through
 * `save_platform_model_routing`.
 */
export const PlatformModelRoutingPolicySchema = z.object({
  primaryProvider: z.string().max(256).default(''),
  primaryModel: z.string().max(256).default(''),
  fallbackProvider: z.string().max(256).default(''),
  fallbackModel: z.string().max(256).default(''),
  fallbackPolicy: z.object({
    enabled: z.boolean().default(false),
    maxAttempts: z.number().int().positive().default(1),
    timeoutMs: z.number().int().positive().default(30000),
  }).default({ enabled: false, maxAttempts: 1, timeoutMs: 30000 }),
  imageProvider: z.string().max(256).optional(),
  imageModel: z.string().max(256).optional(),
  imageCredentialRef: z.string().max(256).optional(),
}).passthrough()

export type PlatformModelRoutingPolicy = z.infer<typeof PlatformModelRoutingPolicySchema>

/**
 * Structural template for the routing configuration.
 *
 * It carries the mask identity and empty route slots only. The Admin must
 * configure the primary provider and model in Settings > Models; the gateway
 * fails explicitly while `failover.primary` is empty.
 */
export const DEFAULT_CENTRAL_ROUTING_CONFIG: CentralRoutingConfig = {
  version: 1,
  mask: {
    enabled: true,
    publicModelId: 'copy-monster-default',
    publicModelName: 'Model CopyMonster',
    applyToTenantsOnly: true,
  },
  routing: {
    light: {
      provider: '',
      model: '',
      tasks: ['summarization', 'chat_title', 'search', 'quick_reply'],
    },
    heavy: {
      provider: '',
      model: '',
      tasks: ['code_refactor', 'long_form_copy', 'complex_reasoning'],
    },
  },
  failover: {
    enabled: false,
    primary: {
      provider: '',
      model: '',
    },
    chain: [],
  },
  image: {
    provider: '',
    model: '',
    credentialRef: '',
  },
}

/**
 * Project the Admin's policy row onto the configuration the gateway reads.
 *
 * The primary route is copied verbatim. The contingency route becomes the first
 * failover step only when the Admin configured both its provider and model and
 * enabled the failover policy.
 * @param input - `platform_model_routing.policy`, validated here.
 * @returns the equivalent gateway routing configuration.
 */
export function centralRoutingFromPlatformPolicy(input: unknown): CentralRoutingConfig {
  const policy = PlatformModelRoutingPolicySchema.parse(input)
  const fallbackConfigured = policy.fallbackProvider !== '' && policy.fallbackModel !== ''
  const chain: FallbackChainStep[] = fallbackConfigured
    ? [{
        provider: policy.fallbackProvider,
        model: policy.fallbackModel,
        maxRetries: Math.min(Math.max(policy.fallbackPolicy.maxAttempts, 0), 5),
        timeoutMs: Math.min(Math.max(policy.fallbackPolicy.timeoutMs, 1000), 60000),
      }]
    : []

  return {
    version: 1,
    mask: DEFAULT_CENTRAL_ROUTING_CONFIG.mask,
    routing: DEFAULT_CENTRAL_ROUTING_CONFIG.routing,
    failover: {
      enabled: policy.fallbackPolicy.enabled && fallbackConfigured,
      primary: {
        provider: policy.primaryProvider,
        model: policy.primaryModel,
      },
      chain,
    },
    image: {
      provider: policy.imageProvider ?? '',
      model: policy.imageModel ?? '',
      credentialRef: policy.imageCredentialRef ?? '',
    },
  }
}

/**
 * Safely parse untrusted configuration from JSON or Supabase.
 * @throws {z.ZodError} if validation fails.
 */
export function parseCentralRoutingConfig(input: unknown): CentralRoutingConfig {
  return CentralRoutingConfigSchema.parse(input)
}
