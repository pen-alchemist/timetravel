import { defineConfig } from 'vite'
import react from '@vitejs/plugin-react'
import tailwindcss from '@tailwindcss/vite'

const BACKEND = process.env.TIMETRAVEL_API_URL ?? 'http://127.0.0.1:8000'

function apiProxy() {
  return {
    target: BACKEND,
    changeOrigin: false,
    timeout: 320_000,
    proxyTimeout: 320_000,
    configure(proxy) {
      proxy.on('error', (err, _req, res) => {
        if (res && 'writeHead' in res && !res.headersSent) {
          res.writeHead(503, { 'Content-Type': 'application/json' })
          res.end(
            JSON.stringify({
              status: 'error',
              error: `Cannot reach the API at ${BACKEND}. Is the Django server running? (${err.message})`,
            }),
          )
        }
      })
    },
  }
}

const securityHeaders = (scriptSrc) => ({
  'Content-Security-Policy':
    `default-src 'self'; script-src ${scriptSrc}; style-src 'self' 'unsafe-inline'; ` +
    "img-src 'self' data:; font-src 'self' data:; connect-src 'self'; " +
    "object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'",
  'X-Frame-Options': 'DENY',
  'X-Content-Type-Options': 'nosniff',
  'Referrer-Policy': 'no-referrer',
  'Permissions-Policy': 'geolocation=(), microphone=(), camera=()',
})

const DEV_HEADERS = securityHeaders("'self' 'unsafe-inline'")
const PROD_HEADERS = securityHeaders("'self'")

export default defineConfig({
  plugins: [react(), tailwindcss()],
  server: {
    host: '127.0.0.1',
    port: 5173,
    strictPort: true,
    headers: DEV_HEADERS,
    proxy: {
      '/api': apiProxy(),
    },
  },
  preview: {
    host: '127.0.0.1',
    port: 4173,
    strictPort: true,
    headers: PROD_HEADERS,
    proxy: {
      '/api': apiProxy(),
    },
  },
})
