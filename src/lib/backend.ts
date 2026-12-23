'use client'

import { createClient } from '@aws-amplifygen3/backend-client-js'

// Keep return type loose (`any`) until `aws amplifygen3 local gen-types` or `backend gen-types` generates schema types.
type BackendClient = ReturnType<typeof createClient<any>>

let cached: BackendClient | null = null

export function isBackendConfigured(): boolean {
  return Boolean(
    process.env.AMPLIFY_BACKEND_URL && process.env.AMPLIFY_BACKEND_PUBLISHABLE_KEY
  )
}

export function getBackend(): BackendClient {
  if (!isBackendConfigured()) {
    throw new Error('Amplify Gen 3 backend environment variables are not configured.')
  }
  if (!cached) {
    cached = createClient(
      process.env.AMPLIFY_BACKEND_URL!,
      process.env.AMPLIFY_BACKEND_PUBLISHABLE_KEY!
    )
  }
  return cached
}
