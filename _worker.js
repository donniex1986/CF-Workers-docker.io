/**
 * Docker Hub 镜像代理 - Cloudflare Worker
 * 支持：Docker Hub PAT 认证（绕开 CF 共享 IP 的 429 限流）+ proxy token 保护
 *
 * 部署后在 Worker Settings → Variables and Secrets → Secrets 中配置：
 *   DH_USERNAME      = Docker Hub 用户名（不是邮箱，强烈建议配置）
 *   DH_PASSWORD      = Docker Hub Personal Access Token（强烈建议配置）
 *   PROXY_TOKEN_KEY  = openssl rand -base64 32 生成的随机串（公开服务必配）
 */

const REGISTRY = 'https://registry-1.docker.io';
const AUTH = 'https://auth.docker.io/token';

/* ---------- base64url ---------- */
function b64urlEncode(buf) {
  const bytes = new Uint8Array(buf);
  let s = '';
  for (const b of bytes) s += String.fromCharCode(b);
  return btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}
function b64urlDecode(str) {
  str = str.replace(/-/g, '+').replace(/_/g, '/');
  while (str.length % 4) str += '=';
  const bin = atob(str);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

/* ---------- HMAC 签名（proxy token） ---------- */
async function hmacKey(secret) {
  return crypto.subtle.importKey(
    'raw', new TextEncoder().encode(secret),
    { name: 'HMAC', hash: 'SHA-256' }, false, ['sign', 'verify']
  );
}
async function signToken(payload, secret) {
  const data = new TextEncoder().encode(JSON.stringify(payload));
  const sig = await crypto.subtle.sign('HMAC', await hmacKey(secret), data);
  return b64urlEncode(data) + '.' + b64urlEncode(sig);
}
async function verifyToken(token, secret) {
  try {
    const [d, s] = token.split('.');
    if (!d || !s) return null;
    const data = b64urlDecode(d);
    const sig = b64urlDecode(s);
    const ok = await crypto.subtle.verify('HMAC', await hmacKey(secret), sig, data);
    if (!ok) return null;
    const payload = JSON.parse(new TextDecoder().decode(data));
    if (!payload.exp || payload.exp < Math.floor(Date.now() / 1000)) return null;
    return payload;
  } catch {
    return null;
  }
}

/* ---------- 向 Docker Hub 取真实 token（带 PAT） ---------- */
async function getDockerToken(scope, env) {
  const url = new URL(AUTH);
  url.searchParams.set('service', 'registry.docker.io');
  if (scope) url.searchParams.set('scope', scope);

  const headers = {};
  if (env.DH_USERNAME && env.DH_PASSWORD) {
    const cred = btoa(env.DH_USERNAME + ':' + env.DH_PASSWORD);
    headers['Authorization'] = 'Basic ' + cred;
  }
  const r = await fetch(url.toString(), { headers });
  if (!r.ok) return null;
  const j = await r.json();
  return j.token || j.access_token || null;
}

/* ---------- 401 挑战 ---------- */
function unauthorized(host) {
  return new Response(
    JSON.stringify({ errors: [{ code: 'UNAUTHORIZED', message: 'authentication required', detail: null }] }),
    {
      status: 401,
      headers: {
        'Content-Type': 'application/json',
        'WWW-Authenticate': `Bearer realm="https://${host}/token",service="${host}"`,
        'Docker-Distribution-Api-Version': 'registry/2.0',
        'Cache-Control': 'no-store'
      }
    }
  );
}

/* ---------- 主入口 ---------- */
export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const host = url.host;

    /* /__debug：临时诊断端点，只报告 Secret 是否存在（不泄露值），排查完删除 */
    if (url.pathname === '/__debug') {
      return new Response(JSON.stringify({
        DH_USERNAME: !!env.DH_USERNAME,
        DH_PASSWORD: !!env.DH_PASSWORD,
        PROXY_TOKEN_KEY: !!env.PROXY_TOKEN_KEY,
        PROXY_TOKEN_KEY_len: env.PROXY_TOKEN_KEY ? String(env.PROXY_TOKEN_KEY).length : 0
      }), { headers: { 'Content-Type': 'application/json' } });
    }

    /* /token：签发 proxy token，真实 Docker Hub token 不出 Worker */
    if (url.pathname === '/token') {
      const scope = url.searchParams.get('scope') || '';
      const real = await getDockerToken(scope, env);
      if (!real) {
        return new Response(
          JSON.stringify({ errors: [{ code: 'UNAUTHORIZED', message: 'upstream auth failed' }] }),
          { status: 401, headers: { 'Content-Type': 'application/json' } }
        );
      }
      if (!env.PROXY_TOKEN_KEY) {
        // 未配置保护密钥：直接返回真实 token（仅限私用）
        return new Response(JSON.stringify({ token: real }), {
          headers: { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' }
        });
      }
      const proxy = await signToken(
        { scope, exp: Math.floor(Date.now() / 1000) + 300 },
        env.PROXY_TOKEN_KEY
      );
      return new Response(JSON.stringify({ token: proxy, access_token: proxy }), {
        headers: { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' }
      });
    }

    /* /v2/*：验证 proxy token → 用 PAT 取真实 token → 转发 */
    if (url.pathname === '/v2' || url.pathname.startsWith('/v2/')) {
      const authHeader = request.headers.get('Authorization') || '';
      const bearer = authHeader.startsWith('Bearer ') ? authHeader.slice(7) : '';
      if (!bearer) return unauthorized(host);

      let scope = '';
      let realToken = bearer;

      if (env.PROXY_TOKEN_KEY) {
        const payload = await verifyToken(bearer, env.PROXY_TOKEN_KEY);
        if (!payload) return unauthorized(host);
        scope = payload.scope || '';
        realToken = await getDockerToken(scope, env);
        if (!realToken) {
          return new Response(
            JSON.stringify({ errors: [{ code: 'UNAUTHORIZED', message: 'upstream auth failed' }] }),
            { status: 401, headers: { 'Content-Type': 'application/json' } }
          );
        }
      }

      const upstream = new URL(REGISTRY + url.pathname + url.search);
      const headers = new Headers(request.headers);
      headers.delete('Host');
      headers.set('Authorization', 'Bearer ' + realToken);
      headers.set('Accept', request.headers.get('Accept') || '*/*');

      // redirect:'manual' —— 关键：registry 对 blob 返回 307 指向 Docker CDN，
      // 不跟随则由客户端直连 CDN 下载，避免大文件全部经 Worker 中转导致慢/超时。
      const resp = await fetch(upstream.toString(), {
        method: request.method,
        headers,
        body: ['GET', 'HEAD'].includes(request.method) ? undefined : request.body,
        redirect: 'manual'
      });

      const outHeaders = new Headers(resp.headers);
      outHeaders.delete('www-authenticate');

      // 307/302 时把 Location 补成绝对 URL（相对路径场景），让客户端能正确直连
      if ([301, 302, 307, 308].includes(resp.status)) {
        const loc = outHeaders.get('Location');
        if (loc) {
          try {
            outHeaders.set('Location', new URL(loc, upstream).toString());
          } catch (e) {
            // Location 已是绝对 URL，无需处理
          }
        }
      }

      return new Response(resp.body, { status: resp.status, headers: outHeaders });
    }

    return new Response('Not found', { status: 404 });
  }
};
