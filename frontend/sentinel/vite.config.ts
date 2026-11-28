import { defineConfig, loadEnv } from 'vite'
import react from '@vitejs/plugin-react'

export default defineConfig(({ command, mode, isPreview }) => {
  const env = loadEnv(mode, '.', '')
  const target = env.SENTINEL_BACKEND_URL || 'http://127.0.0.1:8000'
  return {
    plugins: [react()],
    // Only the read-only health check is proxied by the development server.
    ...(command === 'serve' && !isPreview && {
      server: {
        proxy: {
          '^/health$': { target, changeOrigin: true },
        },
      },
    }),
  }
})
