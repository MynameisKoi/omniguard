import react from '@vitejs/plugin-react'
import { defineConfig } from 'vite'

// the dashboard calls /api/... and vite passes it on to the backend, so only
// this one port has to be reachable (works through a forwarded/shared link)
const allowedHosts = ['.trycloudflare.com', '.ngrok-free.app', '.ngrok.io']
const proxy = {
  '/api': {
    target: 'http://localhost:8000',
    changeOrigin: true,
    ws: true,   // live alerts websocket
    rewrite: (path) => path.replace(/^\/api/, ''),
  },
}

// https://vite.dev/config/
export default defineConfig({
  plugins: [react()],
  // dev server (vite)
  server: { allowedHosts, proxy },
  // production preview (vite preview) — serves the built dist/ with the same
  // /api proxy, so the built dashboard talks to the backend just like dev.
  // Used as a stable fallback when the dev dep-optimizer misbehaves.
  preview: { allowedHosts, proxy },
})
