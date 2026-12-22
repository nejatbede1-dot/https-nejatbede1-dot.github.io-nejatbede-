export const allowedOrigins = (env) => String(env?.ALLOWED_ORIGINS || '').split(',').map(x => x.trim()).filter(Boolean);

export const apiHeaders = (extra = {}) => ({
  'Cache-Control': 'no-store',
  'X-Content-Type-Options': 'nosniff',
  'Referrer-Policy': 'no-referrer',
  'Content-Security-Policy': "default-src 'none'; frame-ancestors 'none'",
  'X-Frame-Options': 'DENY',
  'Permissions-Policy': 'camera=(), microphone=(), geolocation=()',
  ...extra
});

export const jsonResponse = (body, status = 200, extra = {}) => Response.json(body, {
  status,
  headers: apiHeaders(extra)
});

export const corsHeaders = (request, env, extra = {}) => {
  const origin = request.headers.get('Origin');
  const configured = allowedOrigins(env);
  const allowOrigin = origin && (configured.includes('*') || configured.includes(origin)) ? (configured.includes('*') ? '*' : origin) : '';
  return apiHeaders({
    ...(allowOrigin ? { 'Access-Control-Allow-Origin': allowOrigin, 'Vary': 'Origin' } : {}),
    ...extra
  });
};

export const corsPreflight = (request, env, methods, headers = 'Content-Type', requestId = '') => {
  const origin = request.headers.get('Origin');
  const configured = allowedOrigins(env);
  const allowed = !origin || configured.includes('*') || configured.includes(origin);
  if (!allowed) return new Response(null, { status: 403, headers: apiHeaders({ 'X-Content-Type-Options': 'nosniff' }) });
  const extra = {
    'Access-Control-Allow-Methods': methods,
    'Access-Control-Allow-Headers': headers,
    'Access-Control-Max-Age': '600',
    ...(requestId ? { 'X-Request-ID': requestId } : {})
  };
  if (origin) { extra['Access-Control-Allow-Origin'] = configured.includes('*') ? '*' : origin; extra['Vary'] = 'Origin'; }
  return new Response(null, { status: 204, headers: corsHeaders(request, env, extra) });
};
