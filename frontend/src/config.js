// Default to the vite proxy path "/api" (-> localhost:8000, see vite.config.js) for
// BOTH dev and the production `vite preview` we serve on the LAN, so the dashboard
// works same-origin from any machine that can open the page (no CORS, no baked-in
// host). Docker/other deploys set VITE_API_URL to an absolute backend URL.
export const API_URL = import.meta.env.VITE_API_URL || "/api"
export const WS_URL = API_URL.startsWith("/")
    ? `${location.protocol === "https:" ? "wss" : "ws"}://${location.host}${API_URL}`
    : API_URL.replace(/^http/, "ws")
