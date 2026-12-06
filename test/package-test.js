import assert from 'node:assert/strict'
import { createRequire } from 'node:module'
import { describe, it } from 'node:test'

const require = createRequire(import.meta.url)

describe('package entry', () => {
  it('import() exposes the plugin', async () => {
    const plugin = await import('haraka-plugin-bounce')
    assert.equal(typeof plugin.register, 'function')
    assert.equal(typeof plugin.bounce_spf, 'function')
    assert.equal(typeof plugin.validate_bounce, 'function')
  })

  it('require() returns the same module, as plugin loaders do', async () => {
    const plugin = require('haraka-plugin-bounce')
    const esm = await import('haraka-plugin-bounce')
    assert.equal(plugin.validate_bounce, esm.validate_bounce)
  })

  it('rejects deep imports', async () => {
    await assert.rejects(import('haraka-plugin-bounce/lib/spf.js'), { code: 'ERR_PACKAGE_PATH_NOT_EXPORTED' })
  })
})
