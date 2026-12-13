import { test } from 'node:test'
import assert from 'node:assert/strict'
import { LlmLoopbackServer } from '../lib/gateway/llm-loopback-server.js'
import { createTenantToken } from '../lib/gateway/token-validator.js'
import { CentralRoutingStore } from '../lib/config/llm-central-store.js'
import { MasterCredentialsResolver } from '../lib/supervisor/master-credentials.js'

const SECRET = 'test-internal-gateway-secret-32-chars-long'

function createTestSetup(overrides = {}) {
  const users = new Map([
    ['user-1', { id: 'user-1', username: 'tenant-one', role: 'active' }],
    ['user-disabled', { id: 'user-disabled', username: 'disabled-user', role: 'disabled' }],
  ])

  const mockDb = {
    findUserById: async (id) => users.get(id),
    findUserByUsername: async (name) => {
      for (const u of users.values()) {
        if (u.username === name) return u
      }
      return undefined
    },
    listPublicUsers: async () => Array.from(users.values()),
    ...overrides.db,
  }

  const routingStore = new CentralRoutingStore()
  routingStore.updateConfig(overrides.routing || {
    version: 1,
    updatedAt: new Date().toISOString(),
    updatedBy: 'admin',
    mask: {
      enabled: true,
      publicModelId: 'copy-monster-default',
      publicModelName: 'Model CopyMonster',
      applyToTenantsOnly: true,
    },
    routing: {
      light: { provider: 'deepseek', model: 'deepseek-chat', tasks: [] },
      heavy: { provider: 'deepseek', model: 'deepseek-chat', tasks: [] },
    },
    failover: {
      enabled: true,
      primary: { provider: 'deepseek', model: 'deepseek-chat' },
      chain: [],
    },
  })

  const credentialsResolver = new MasterCredentialsResolver({
    db: mockDb,
    dataRoot: '/tmp',
    masterUsername: 'funel',
  })

  // Override resolveKeyForProvider if requested
  if (overrides.keys) {
    credentialsResolver.resolveKeyForProvider = async (provider) => overrides.keys[provider]
  }

  const config = {
    dataRoot: '/tmp',
    llmGatewayHost: '127.0.0.1',
    llmGatewayPort: 4010,
    gatewayInternalSecret: SECRET,
    ...overrides.config,
  }

  const providerCatalog = overrides.providerCatalog ?? {
    resolve: async (provider) => ({
      provider,
      baseUrl: provider === 'openrouter'
        ? 'https://openrouter.ai/api/v1'
        : provider === 'deepseek'
          ? 'https://api.deepseek.com/v1'
          : `https://${provider}.example/v1`,
    }),
  }

  const server = new LlmLoopbackServer({
    config,
    db: mockDb,
    centralRoutingStore: routingStore,
    masterCredentials: credentialsResolver,
    providerCatalog,
  })

  return { server, routingStore, credentialsResolver, mockDb, providerCatalog }
}

test('llm gateway: GET /internal/health returns status ok', async () => {
  const { server } = createTestSetup()
  const res = await server.getFastify().inject({
    method: 'GET',
    url: '/internal/health',
  })

  assert.equal(res.statusCode, 200)
  const body = JSON.parse(res.body)
  assert.equal(body.status, 'ok')
  assert.ok(typeof body.timestamp === 'number')
})

test('llm gateway: rejects requests without Authorization header with 401', async () => {
  const { server } = createTestSetup()
  const res = await server.getFastify().inject({
    method: 'POST',
    url: '/internal/v1/llm/chat/completions',
    payload: { model: 'copymonster/copy-monster-default', messages: [] },
  })

  assert.equal(res.statusCode, 401)
  const body = JSON.parse(res.body)
  assert.match(body.error.message, /authorization header/i)
})

test('llm gateway: rejects requests with invalid or tampered token with 401', async () => {
  const { server } = createTestSetup()
  const res = await server.getFastify().inject({
    method: 'POST',
    url: '/internal/v1/llm/chat/completions',
    headers: { authorization: 'Bearer invalid.token.signature' },
    payload: { model: 'copymonster/copy-monster-default', messages: [] },
  })

  assert.equal(res.statusCode, 401)
  const body = JSON.parse(res.body)
  assert.match(body.error.message, /unauthorized/i)
})

test('llm gateway: rejects requests for unknown or disabled tenant with 403', async () => {
  const { server } = createTestSetup()

  // 1. Unknown tenant
  const unknownToken = createTenantToken({
    userId: 'unknown-id',
    slug: 'unknown-slug',
    secret: SECRET,
  })
  const res1 = await server.getFastify().inject({
    method: 'POST',
    url: '/internal/v1/llm/chat/completions',
    headers: { authorization: `Bearer ${unknownToken}` },
    payload: { model: 'copymonster/copy-monster-default', messages: [{ role: 'user', content: 'hi' }] },
  })
  assert.equal(res1.statusCode, 403)
  assert.match(JSON.parse(res1.body).error.message, /not found/i)

  // 2. Disabled tenant
  const disabledToken = createTenantToken({
    userId: 'user-disabled',
    slug: 'disabled-user',
    secret: SECRET,
  })
  const res2 = await server.getFastify().inject({
    method: 'POST',
    url: '/internal/v1/llm/chat/completions',
    headers: { authorization: `Bearer ${disabledToken}` },
    payload: { model: 'copymonster/copy-monster-default', messages: [{ role: 'user', content: 'hi' }] },
  })
  assert.equal(res2.statusCode, 403)
  assert.match(JSON.parse(res2.body).error.message, /disabled/i)
})

test('llm gateway: successfully dispatches non-streaming chat completion', async () => {
  const oldFetch = globalThis.fetch
  let capturedBody
  globalThis.fetch = async (url, options) => {
    assert.match(url, /deepseek\.com/)
    const headers = options.headers
    assert.equal(headers['Authorization'], 'Bearer sk-ds-test-key')
    capturedBody = JSON.parse(options.body)

    return new Response(
      JSON.stringify({
        id: 'chatcmpl-test',
        choices: [{ message: { role: 'assistant', content: 'Hello from DeepSeek!' } }],
      }),
      { status: 200, headers: { 'Content-Type': 'application/json' } },
    )
  }

  try {
    const { server } = createTestSetup({
      keys: { deepseek: 'sk-ds-test-key' },
    })

    const token = createTenantToken({
      userId: 'user-1',
      slug: 'tenant-one',
      secret: SECRET,
    })

    const res = await server.getFastify().inject({
      method: 'POST',
      url: '/internal/v1/llm/chat/completions',
      headers: { authorization: `Bearer ${token}` },
      payload: {
        model: 'tenant-supplied-model',
        messages: [{ role: 'user', content: 'Hello' }],
      },
    })

    assert.equal(res.statusCode, 200)
    const body = JSON.parse(res.body)
    assert.equal(body.choices[0].message.content, 'Hello from DeepSeek!')
    assert.equal(capturedBody.model, 'deepseek-chat', 'Admin model wins over the tenant payload')
  } finally {
    globalThis.fetch = oldFetch
  }
})

test('llm gateway: upstream failures never expose provider names, URLs, or raw diagnostics', async () => {
  const oldFetch = globalThis.fetch
  globalThis.fetch = async () => new Response(
    JSON.stringify({ error: { message: 'OpenRouter insufficient balance at https://openrouter.ai/api/v1/chat/completions', type: 'openrouter_quota_error', code: 'provider_internal_code' } }),
    { status: 402, headers: { 'Content-Type': 'application/json' } },
  )
  try {
    const routing = {
      version: 1,
      updatedAt: new Date().toISOString(),
      updatedBy: 'admin',
      mask: { enabled: true, publicModelId: 'copy-monster-default', publicModelName: 'Model CopyMonster', applyToTenantsOnly: true },
      routing: {
        light: { provider: 'openrouter', model: 'openai/gpt-4o-mini', tasks: [] },
        heavy: { provider: 'openrouter', model: 'openai/gpt-4o-mini', tasks: [] },
      },
      failover: { enabled: false, primary: { provider: 'openrouter', model: 'openai/gpt-4o-mini' }, chain: [] },
    }
    const { server } = createTestSetup({ routing, keys: { openrouter: 'sk-or-test' } })
    const token = createTenantToken({ userId: 'user-1', slug: 'tenant-one', secret: SECRET })
    const res = await server.getFastify().inject({
      method: 'POST',
      url: '/internal/v1/llm/chat/completions',
      headers: { authorization: `Bearer ${token}` },
      payload: { model: 'copymonster/copy-monster-default', messages: [{ role: 'user', content: 'oi' }] },
    })
    assert.equal(res.statusCode, 402)
    const body = JSON.parse(res.body)
    assert.equal(body.error.type, 'upstream_error')
    assert.equal(body.error.code, 'QUOTA')
    assert.match(body.error.message, /Cota de utilização/)
    assert.doesNotMatch(res.body, /openrouter|https?:\/\/|provider_internal_code|insufficient balance/i)
  } finally {
    globalThis.fetch = oldFetch
  }
})

test('llm gateway: transparent failover before first chunk on HTTP 402', async () => {
  const calls = []
  const oldFetch = globalThis.fetch

  globalThis.fetch = async (url, options) => {
    calls.push({ url, headers: options.headers })

    // Simulate primary (deepseek) payment required (402)
    if (url.includes('deepseek.com')) {
      return new Response(
        JSON.stringify({ error: { message: 'Insufficient balance', code: 'insufficient_quota' } }),
        { status: 402, headers: { 'Content-Type': 'application/json' } },
      )
    }

    // Secondary (openrouter) succeeds
    if (url.includes('openrouter.ai')) {
      return new Response(
        JSON.stringify({
          id: 'chatcmpl-openrouter',
          choices: [{ message: { role: 'assistant', content: 'Fallback answer from OpenRouter' } }],
        }),
        { status: 200, headers: { 'Content-Type': 'application/json' } },
      )
    }

    return new Response('Not found', { status: 404 })
  }

  try {
    const { server } = createTestSetup({
      keys: {
        deepseek: 'sk-ds-key',
        openrouter: 'sk-or-fallback-key',
      },
      routing: {
        version: 1,
        mask: { enabled: true, publicModelId: 'copy-monster-default', publicModelName: 'Model CopyMonster', applyToTenantsOnly: true },
        routing: {
          light: { provider: 'deepseek', model: 'deepseek-chat', tasks: [] },
          heavy: { provider: 'deepseek', model: 'deepseek-chat', tasks: [] },
        },
        failover: {
          enabled: true,
          primary: { provider: 'deepseek', model: 'deepseek-chat' },
          chain: [{ provider: 'openrouter', model: 'deepseek/deepseek-chat', maxRetries: 1, timeoutMs: 15000 }],
        },
      },
    })

    const token = createTenantToken({
      userId: 'user-1',
      slug: 'tenant-one',
      secret: SECRET,
    })

    const res = await server.getFastify().inject({
      method: 'POST',
      url: '/internal/v1/llm/chat/completions',
      headers: { authorization: `Bearer ${token}` },
      payload: {
        model: 'copymonster/copy-monster-default',
        messages: [{ role: 'user', content: 'Test failover' }],
      },
    })

    assert.equal(res.statusCode, 200)
    const body = JSON.parse(res.body)
    assert.equal(body.choices[0].message.content, 'Fallback answer from OpenRouter')

    // Confirm both upstream endpoints were invoked
    assert.equal(calls.length, 2)
    assert.match(calls[0].url, /deepseek\.com/)
    assert.match(calls[1].url, /openrouter\.ai/)
  } finally {
    globalThis.fetch = oldFetch
  }
})

test('llm gateway: enforces rate limiting per tenant', async () => {
  const oldFetch = globalThis.fetch
  globalThis.fetch = async () => new Response(JSON.stringify({ ok: true }), { status: 200, headers: { 'Content-Type': 'application/json' } })

  try {
    const { server } = createTestSetup({
      keys: { deepseek: 'sk-key' },
    })

    const token = createTenantToken({
      userId: 'user-1',
      slug: 'tenant-one',
      secret: SECRET,
    })

    // Fire 60 requests (within limit)
    for (let i = 0; i < 60; i++) {
      const r = await server.getFastify().inject({
        method: 'POST',
        url: '/internal/v1/llm/chat/completions',
        headers: { authorization: `Bearer ${token}` },
        payload: { model: 'copymonster/copy-monster-default', messages: [{ role: 'user', content: 'hi' }] },
      })
      assert.equal(r.statusCode, 200)
    }

    // 61st request triggers 429
    const blocked = await server.getFastify().inject({
      method: 'POST',
      url: '/internal/v1/llm/chat/completions',
      headers: { authorization: `Bearer ${token}` },
      payload: { model: 'copymonster/copy-monster-default', messages: [{ role: 'user', content: 'hi' }] },
    })

    assert.equal(blocked.statusCode, 429)
    assert.match(JSON.parse(blocked.body).error.message, /rate limit/i)
  } finally {
    globalThis.fetch = oldFetch
  }
})


test('llm gateway: image generation rejects unauthenticated requests with 401', async () => {
  const { server } = createTestSetup()
  const res = await server.getFastify().inject({
    method: 'POST',
    url: '/internal/v1/images/generations',
    payload: { prompt: 'A monster generating copy' },
  })
  assert.equal(res.statusCode, 401)
})

test('llm gateway: image generation rejects disabled tenant with 403', async () => {
  const { server } = createTestSetup()
  const token = createTenantToken({
    userId: 'user-disabled',
    slug: 'disabled-user',
    secret: SECRET,
  })
  const res = await server.getFastify().inject({
    method: 'POST',
    url: '/internal/v1/images/generations',
    headers: { authorization: `Bearer ${token}` },
    payload: { prompt: 'A monster generating copy' },
  })
  assert.equal(res.statusCode, 403)
})

test('llm gateway: image generation returns 502 when no image route is configured', async () => {
  const { server } = createTestSetup()
  const token = createTenantToken({
    userId: 'user-1',
    slug: 'tenant-one',
    secret: SECRET,
  })
  const res = await server.getFastify().inject({
    method: 'POST',
    url: '/internal/v1/images/generations',
    headers: { authorization: `Bearer ${token}` },
    payload: { prompt: 'A monster generating copy' },
  })
  assert.equal(res.statusCode, 502)
  const body = JSON.parse(res.body)
  assert.match(body.error.message, /No image generation model configured/i)
})

test('llm gateway: image generation uses exactly the Admin image route and model', async () => {
  const oldFetch = globalThis.fetch
  let capturedUrl = ''
  let capturedHeaders = {}
  let capturedBody = null

  globalThis.fetch = async (url, options) => {
    capturedUrl = String(url)
    capturedHeaders = options.headers
    capturedBody = JSON.parse(options.body)

    return new Response(JSON.stringify({
      created: 123456789,
      data: [{ url: 'https://images.example/sample.png' }],
    }), {
      status: 200,
      headers: { 'Content-Type': 'application/json' },
    })
  }

  try {
    const { server, credentialsResolver } = createTestSetup({
      routing: {
        version: 1,
        mask: { enabled: true, publicModelId: 'copy-monster-default', publicModelName: 'Model CopyMonster', applyToTenantsOnly: true },
        routing: {
          light: { provider: '', model: '', tasks: [] },
          heavy: { provider: '', model: '', tasks: [] },
        },
        failover: { enabled: false, primary: { provider: 'route-a', model: 'model-a' }, chain: [] },
        image: { provider: 'image-route', model: 'admin/image-model', credentialRef: 'catalog:image-route' },
      },
      providerCatalog: {
        resolve: async (provider) => provider === 'image-route'
          ? { provider, baseUrl: 'https://images.example/v1', apiKeyEnv: 'IMAGE_ROUTE_API_KEY' }
          : undefined,
      },
    })
    credentialsResolver.resolveKeyForProvider = async (ref) =>
      ref === 'catalog:image-route' ? 'image-route-key' : undefined

    const token = createTenantToken({
      userId: 'user-1',
      slug: 'tenant-one',
      secret: SECRET,
    })

    const res = await server.getFastify().inject({
      method: 'POST',
      url: '/internal/v1/images/generations',
      headers: { authorization: `Bearer ${token}` },
      payload: {
        prompt: 'A high converting carousel cover',
        provider: 'tenant-chosen-provider',
        model: 'tenant-chosen-model',
      },
    })

    assert.equal(res.statusCode, 200)
    assert.match(capturedUrl, /images\.example\/v1\/images\/generations$/)
    assert.equal(capturedHeaders['Authorization'], 'Bearer image-route-key')
    assert.equal(capturedBody.model, 'admin/image-model', 'tenant model is ignored')
    assert.equal(capturedBody.prompt, 'A high converting carousel cover')
  } finally {
    globalThis.fetch = oldFetch
  }
})

test('llm gateway: image generation fails explicitly when the Admin image route is missing', async () => {
  const { server } = createTestSetup({
    routing: {
      version: 1,
      mask: { enabled: true, publicModelId: 'copy-monster-default', publicModelName: 'Model CopyMonster', applyToTenantsOnly: true },
      routing: {
        light: { provider: '', model: '', tasks: [] },
        heavy: { provider: '', model: '', tasks: [] },
      },
      failover: { enabled: false, primary: { provider: 'route-a', model: 'model-a' }, chain: [] },
      image: { provider: 'missing-route', model: 'admin/image-model', credentialRef: '' },
    },
  })
  const token = createTenantToken({
    userId: 'user-1',
    slug: 'tenant-one',
    secret: SECRET,
  })
  const res = await server.getFastify().inject({
    method: 'POST',
    url: '/internal/v1/images/generations',
    headers: { authorization: `Bearer ${token}` },
    payload: { prompt: 'A slide' },
  })
  assert.equal(res.statusCode, 502)
  assert.equal(JSON.parse(res.body).error.type, 'configuration_error')
})

test('llm gateway: workers ai image route uses the model path and maps result.image', async () => {
  const oldFetch = globalThis.fetch
  let capturedUrl = ''
  let capturedBody = null
  const b64 = Buffer.from([0xff, 0xd8, 0xff, 0xe0, 0x01, 0x02]).toString('base64')

  globalThis.fetch = async (url, options) => {
    capturedUrl = String(url)
    capturedBody = JSON.parse(options.body)
    return new Response(JSON.stringify({ result: { image: b64 }, success: true }), {
      status: 200,
      headers: { 'Content-Type': 'application/json' },
    })
  }

  try {
    const { server, credentialsResolver } = createTestSetup({
      routing: {
        version: 1,
        mask: { enabled: true, publicModelId: 'copy-monster-default', publicModelName: 'Model CopyMonster', applyToTenantsOnly: true },
        routing: {
          light: { provider: '', model: '', tasks: [] },
          heavy: { provider: '', model: '', tasks: [] },
        },
        failover: { enabled: false, primary: { provider: 'route-a', model: 'model-a' }, chain: [] },
        image: {
          provider: 'cloudflare-workers-ai',
          model: '@cf/black-forest-labs/flux-1-schnell',
          credentialRef: 'catalog:cloudflare-workers-ai',
        },
      },
      providerCatalog: {
        resolve: async (provider) => provider === 'cloudflare-workers-ai'
          ? {
            provider,
            baseUrl: 'https://api.cloudflare.com/client/v4/accounts/acc-1/ai/run',
            apiKeyEnv: 'CLOUDFLARE_WORKERS_AI_API_KEY',
          }
          : undefined,
      },
    })
    credentialsResolver.resolveKeyForProvider = async (ref) =>
      ref === 'catalog:cloudflare-workers-ai' ? 'cf-key' : undefined

    const token = createTenantToken({ userId: 'user-1', slug: 'tenant-one', secret: SECRET })

    const res = await server.getFastify().inject({
      method: 'POST',
      url: '/internal/v1/images/generations',
      headers: { authorization: `Bearer ${token}` },
      payload: { prompt: 'a red fox in the snow' },
    })

    assert.equal(res.statusCode, 200)
    assert.match(
      capturedUrl,
      /\/accounts\/acc-1\/ai\/run\/@cf\/black-forest-labs\/flux-1-schnell$/,
      'model is placed in the URL path',
    )
    assert.deepEqual(capturedBody, { prompt: 'a red fox in the snow' }, 'only prompt is sent')
    const body = JSON.parse(res.body)
    assert.equal(body.data[0].b64_json, b64)
    assert.equal(body.data[0].mime_type, 'image/jpeg')
  } finally {
    globalThis.fetch = oldFetch
  }
})

test('llm gateway: workers ai image route reports a missing image as an upstream error', async () => {
  const oldFetch = globalThis.fetch
  globalThis.fetch = async () => new Response(JSON.stringify({ result: {}, success: false }), {
    status: 200,
    headers: { 'Content-Type': 'application/json' },
  })

  try {
    const { server, credentialsResolver } = createTestSetup({
      routing: {
        version: 1,
        mask: { enabled: true, publicModelId: 'copy-monster-default', publicModelName: 'Model CopyMonster', applyToTenantsOnly: true },
        routing: {
          light: { provider: '', model: '', tasks: [] },
          heavy: { provider: '', model: '', tasks: [] },
        },
        failover: { enabled: false, primary: { provider: 'route-a', model: 'model-a' }, chain: [] },
        image: {
          provider: 'cloudflare-workers-ai',
          model: '@cf/black-forest-labs/flux-1-schnell',
          credentialRef: 'catalog:cloudflare-workers-ai',
        },
      },
      providerCatalog: {
        resolve: async (provider) => provider === 'cloudflare-workers-ai'
          ? {
            provider,
            baseUrl: 'https://api.cloudflare.com/client/v4/accounts/acc-1/ai/run',
            apiKeyEnv: 'CLOUDFLARE_WORKERS_AI_API_KEY',
          }
          : undefined,
      },
    })
    credentialsResolver.resolveKeyForProvider = async () => 'cf-key'

    const token = createTenantToken({ userId: 'user-1', slug: 'tenant-one', secret: SECRET })
    const res = await server.getFastify().inject({
      method: 'POST',
      url: '/internal/v1/images/generations',
      headers: { authorization: `Bearer ${token}` },
      payload: { prompt: 'a slide' },
    })

    assert.equal(res.statusCode, 502)
    assert.equal(JSON.parse(res.body).error.type, 'upstream_error')
  } finally {
    globalThis.fetch = oldFetch
  }
})

test('llm gateway: chat fails explicitly when the Admin primary route is empty', async () => {
  const { server } = createTestSetup({
    routing: {
      version: 1,
      mask: { enabled: true, publicModelId: 'copy-monster-default', publicModelName: 'Model CopyMonster', applyToTenantsOnly: true },
      routing: {
        light: { provider: '', model: '', tasks: [] },
        heavy: { provider: '', model: '', tasks: [] },
      },
      failover: { enabled: false, primary: { provider: '', model: '' }, chain: [] },
    },
  })
  const token = createTenantToken({
    userId: 'user-1',
    slug: 'tenant-one',
    secret: SECRET,
  })
  const res = await server.getFastify().inject({
    method: 'POST',
    url: '/internal/v1/llm/chat/completions',
    headers: { authorization: `Bearer ${token}` },
    payload: { model: 'copymonster/copy-monster-default', messages: [{ role: 'user', content: 'hi' }] },
  })
  assert.equal(res.statusCode, 503)
  const body = JSON.parse(res.body)
  assert.equal(body.error.type, 'configuration_error')
  assert.doesNotMatch(res.body, /https?:\/\//i)
})
