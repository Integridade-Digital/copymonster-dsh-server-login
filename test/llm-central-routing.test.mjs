import test from 'node:test'
import assert from 'node:assert/strict'
import { rmSync, readFileSync } from 'node:fs'
import { join } from 'node:path'
import {
  CentralRoutingConfigSchema,
  DEFAULT_CENTRAL_ROUTING_CONFIG,
  PLATFORM_MODEL_ROUTING_TABLE,
  centralRoutingFromPlatformPolicy,
  parseCentralRoutingConfig,
} from '../lib/config/llm-central-routing.js'
import { CentralRoutingStore } from '../lib/config/llm-central-store.js'

test('llm-central-routing schema: DEFAULT_CENTRAL_ROUTING_CONFIG is valid', () => {
  const config = parseCentralRoutingConfig(DEFAULT_CENTRAL_ROUTING_CONFIG)
  assert.equal(config.version, 1)
  assert.equal(config.mask.enabled, true)
  assert.equal(config.mask.publicModelName, 'Model CopyMonster')
  assert.equal(config.mask.publicModelId, 'copy-monster-default')
  assert.equal(config.mask.applyToTenantsOnly, true)
  assert.equal(config.routing.light.provider, '')
  assert.equal(config.routing.light.model, '')
  assert.equal(config.routing.heavy.provider, '')
  assert.equal(config.routing.heavy.model, '')
  assert.equal(config.failover.enabled, false)
  assert.equal(config.failover.primary.provider, '')
  assert.equal(config.failover.primary.model, '')
  assert.equal(config.failover.chain.length, 0)
  assert.equal(config.image.provider, '')
  assert.equal(config.image.model, '')
  assert.equal(config.image.credentialRef, '')
})

test('llm-central-routing schema: rejects invalid configs', () => {
  assert.throws(() => {
    parseCentralRoutingConfig({
      version: 0,
    })
  })

  assert.throws(() => {
    parseCentralRoutingConfig({
      ...DEFAULT_CENTRAL_ROUTING_CONFIG,
      mask: {
        ...DEFAULT_CENTRAL_ROUTING_CONFIG.mask,
        applyToTenantsOnly: false, // must be literal true
      },
    })
  })
})

test('llm-central-routing mapping: copies the Admin policy verbatim', () => {
  const config = centralRoutingFromPlatformPolicy({
    primaryProvider: 'route-a',
    primaryModel: 'model-a',
    fallbackProvider: 'route-b',
    fallbackModel: 'model-b',
    fallbackPolicy: { enabled: true, maxAttempts: 2, timeoutMs: 30000 },
    imageProvider: 'route-c',
    imageModel: 'model-c',
    imageCredentialRef: 'catalog:route-c',
  })

  assert.equal(config.failover.primary.provider, 'route-a')
  assert.equal(config.failover.primary.model, 'model-a')
  assert.equal(config.failover.enabled, true)
  assert.deepEqual(config.failover.chain, [
    { provider: 'route-b', model: 'model-b', maxRetries: 2, timeoutMs: 30000 },
  ])
  assert.deepEqual(config.image, {
    provider: 'route-c',
    model: 'model-c',
    credentialRef: 'catalog:route-c',
  })
})

test('llm-central-routing mapping: an empty Admin policy leaves every route empty', () => {
  const config = centralRoutingFromPlatformPolicy({})
  assert.equal(config.failover.primary.provider, '')
  assert.equal(config.failover.primary.model, '')
  assert.equal(config.failover.enabled, false)
  assert.equal(config.failover.chain.length, 0)
  assert.equal(config.image.provider, '')
})

test('CentralRoutingStore: throws when neither Supabase nor cache is available in production', async () => {
  const tmpDir = join('/tmp', `store-test-${Date.now()}`)
  const prevEnv = process.env.NODE_ENV
  process.env.NODE_ENV = 'production'
  const store = new CentralRoutingStore({
    cacheDir: tmpDir,
  })

  try {
    await assert.rejects(async () => {
      await store.loadOnBoot()
    }, /no LLM routing configuration found/)
  } finally {
    process.env.NODE_ENV = prevEnv
    rmSync(tmpDir, { recursive: true, force: true })
  }
})

test('CentralRoutingStore: loads and caches the Admin policy from platform_model_routing', async () => {
  const tmpDir = join('/tmp', `store-test-sb-${Date.now()}`)
  const policy = {
    primaryProvider: 'route-a',
    primaryModel: 'model-a',
    fallbackProvider: 'route-b',
    fallbackModel: 'model-b',
    fallbackPolicy: { enabled: true, maxAttempts: 3, timeoutMs: 12000 },
    imageProvider: 'route-c',
    imageModel: 'model-c',
    imageCredentialRef: 'catalog:route-c',
  }
  const mockSupabase = {
    from(table) {
      assert.equal(table, PLATFORM_MODEL_ROUTING_TABLE)
      return {
        select(cols) {
          assert.equal(cols, 'policy')
          return {
            eq(column, value) {
              assert.equal(column, 'singleton')
              assert.equal(value, true)
              return {
                async maybeSingle() {
                  return { data: { policy }, error: null }
                },
              }
            },
          }
        },
      }
    },
  }

  const store = new CentralRoutingStore({
    supabaseClient: mockSupabase,
    cacheDir: tmpDir,
  })

  const cfg = await store.loadOnBoot()
  assert.equal(cfg.failover.primary.provider, 'route-a')
  assert.equal(cfg.failover.primary.model, 'model-a')
  assert.equal(cfg.failover.chain[0].provider, 'route-b')
  assert.equal(cfg.image.model, 'model-c')

  // Verify disk cache mirrors the mapped Admin policy
  const cacheFile = join(tmpDir, 'platform-model-routing.cache.json')
  const saved = JSON.parse(readFileSync(cacheFile, 'utf-8'))
  assert.equal(saved.failover.primary.model, 'model-a')

  rmSync(tmpDir, { recursive: true, force: true })
})

test('CentralRoutingStore: falls back to disk cache if Supabase query fails', async () => {
  const tmpDir = join('/tmp', `store-test-fail-${Date.now()}`)
  const failingSupabase = {
    from() {
      return {
        select() {
          return {
            eq() {
              return {
                async maybeSingle() {
                  return { data: null, error: new Error('Network timeout') }
                },
              }
            },
          }
        },
      }
    },
  }

  // Pre-seed disk cache with version 5
  const store1 = new CentralRoutingStore({ cacheDir: tmpDir })
  store1.updateConfig({
    ...DEFAULT_CENTRAL_ROUTING_CONFIG,
    version: 5,
    mask: {
      ...DEFAULT_CENTRAL_ROUTING_CONFIG.mask,
      publicModelName: 'Cached CopyMonster',
    },
  })

  // Start with failing Supabase
  const store2 = new CentralRoutingStore({
    supabaseClient: failingSupabase,
    cacheDir: tmpDir,
  })

  const cfg = await store2.loadOnBoot()
  assert.equal(cfg.version, 5)
  assert.equal(cfg.mask.publicModelName, 'Cached CopyMonster')

  rmSync(tmpDir, { recursive: true, force: true })
})

test('CentralRoutingConfigSchema accepts an explicit image route', () => {
  const config = CentralRoutingConfigSchema.parse({
    ...DEFAULT_CENTRAL_ROUTING_CONFIG,
    image: { provider: 'route-c', model: 'model-c', credentialRef: 'catalog:route-c' },
  })
  assert.equal(config.image.provider, 'route-c')
})
