const AUTH_COOKIE = "portfolio_session";
const SESSION_SECONDS = 60 * 60 * 12;
const encoder = new TextEncoder();

export default {
  async fetch(request, env) {
    if ((!env.PORTFOLIO_PASSWORD && !env.PASSWORD_HASH) || !env.SESSION_SECRET) {
      return send("Portfolio configuration is unavailable.", 503, "text/plain; charset=utf-8");
    }

    const url = new URL(request.url);
    if (env.ALLOWED_HOST && url.hostname !== env.ALLOWED_HOST) {
      return send("Not found", 404, "text/plain; charset=utf-8");
    }

    if (request.method === "GET" && url.pathname === "/styles.css") {
      const asset = await env.ASSETS.fetch(request);
      return withHeaders(asset, { "Cache-Control": "public, max-age=3600" });
    }

    if (request.method === "GET" && url.pathname === "/robots.txt") {
      return send("User-agent: *\nDisallow: /\n", 200, "text/plain; charset=utf-8", {
        "Cache-Control": "public, max-age=3600"
      });
    }

    if (request.method === "GET" && url.pathname === "/") {
      return await authenticated(request, env)
        ? redirect("/portfolio")
        : send(gatePage(env.SITE_TITLE || "Pablo Boerr - Private Portfolio"));
    }

    if (request.method === "POST" && url.pathname === "/login") {
      return login(request, env);
    }

    if (request.method === "POST" && url.pathname === "/logout") {
      return redirect("/", { "Set-Cookie": clearSessionCookie(request) });
    }

    if (request.method === "GET" && url.pathname === "/portfolio") {
      return await authenticated(request, env)
        ? send(portfolioPage())
        : redirect("/");
    }

    if (request.method === "GET" && url.pathname === "/media/sales-analytics-mobile.png") {
      if (!await authenticated(request, env)) {
        return send("Not found", 404, "text/plain; charset=utf-8");
      }
      const asset = await env.ASSETS.fetch(request);
      return withHeaders(asset, { "Cache-Control": "private, no-store" });
    }

    return send("Not found", 404, "text/plain; charset=utf-8");
  }
};

async function login(request, env) {
  if (env.LOGIN_RATE_LIMITER) {
    const clientIp = request.headers.get("CF-Connecting-IP") || "unknown";
    const { success } = await env.LOGIN_RATE_LIMITER.limit({ key: clientIp });
    if (!success) {
      return send(gatePage(env.SITE_TITLE, "Too many attempts. Try again shortly."), 429, undefined, {
        "Retry-After": "60"
      });
    }
  }

  const contentLength = Number(request.headers.get("content-length") || "0");
  if (contentLength > 4096) {
    return send(gatePage(env.SITE_TITLE, "Unable to process that request."), 400);
  }

  const body = new URLSearchParams(await request.text());
  if (!await verifyPassword(body.get("password") || "", env)) {
    return send(gatePage(env.SITE_TITLE, "Incorrect password."), 401);
  }

  return redirect("/portfolio", {
    "Set-Cookie": await makeSessionCookie(request, env)
  });
}

function securityHeaders(contentType) {
  return {
    "Content-Type": contentType,
    "Cache-Control": "no-store",
    "Content-Security-Policy":
      "default-src 'none'; style-src 'self'; img-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'",
    "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
    "Referrer-Policy": "no-referrer",
    "X-Robots-Tag": "noindex, nofollow, noarchive",
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY"
  };
}

function send(body, status = 200, contentType = "text/html; charset=utf-8", extraHeaders = {}) {
  return new Response(body, {
    status,
    headers: { ...securityHeaders(contentType), ...extraHeaders }
  });
}

function withHeaders(response, extraHeaders = {}) {
  const headers = new Headers(response.headers);
  Object.entries({ ...securityHeaders(headers.get("Content-Type") || "application/octet-stream"), ...extraHeaders })
    .forEach(([name, value]) => headers.set(name, value));
  return new Response(response.body, {
    status: response.status,
    statusText: response.statusText,
    headers
  });
}

function redirect(location, extraHeaders = {}) {
  return send("Redirecting", 303, "text/plain; charset=utf-8", {
    Location: location,
    ...extraHeaders
  });
}

function parseCookies(header) {
  return (header || "").split(";").reduce((cookies, pair) => {
    const separator = pair.indexOf("=");
    if (separator > 0) {
      cookies[pair.slice(0, separator).trim()] = pair.slice(separator + 1).trim();
    }
    return cookies;
  }, {});
}

async function makeSessionCookie(request, env) {
  const payload = toBase64Url(encoder.encode(JSON.stringify({
    exp: Date.now() + SESSION_SECONDS * 1000,
    nonce: crypto.randomUUID()
  })));
  const signature = await sign(payload, env);
  const secure = new URL(request.url).protocol === "https:" ? "; Secure" : "";
  return `${AUTH_COOKIE}=${payload}.${signature}; HttpOnly; SameSite=Lax; Path=/; Max-Age=${SESSION_SECONDS}${secure}`;
}

function clearSessionCookie(request) {
  const secure = new URL(request.url).protocol === "https:" ? "; Secure" : "";
  return `${AUTH_COOKIE}=; HttpOnly; SameSite=Lax; Path=/; Max-Age=0${secure}`;
}

async function authenticated(request, env) {
  const session = parseCookies(request.headers.get("Cookie"))[AUTH_COOKIE];
  if (!session) return false;

  const separator = session.lastIndexOf(".");
  if (separator < 1) return false;
  const payload = session.slice(0, separator);
  const signature = session.slice(separator + 1);
  if (!await validSignature(payload, signature, env)) return false;

  try {
    const data = JSON.parse(new TextDecoder().decode(fromBase64Url(payload)));
    return Number.isFinite(data.exp) && data.exp > Date.now();
  } catch {
    return false;
  }
}

async function sessionKey(env) {
  return crypto.subtle.importKey(
    "raw",
    encoder.encode(`${env.SESSION_SECRET}\n${env.PORTFOLIO_PASSWORD || env.PASSWORD_HASH}`),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign", "verify"]
  );
}

async function sign(value, env) {
  const signature = await crypto.subtle.sign("HMAC", await sessionKey(env), encoder.encode(value));
  return toBase64Url(new Uint8Array(signature));
}

async function validSignature(value, signature, env) {
  try {
    return crypto.subtle.verify(
      "HMAC",
      await sessionKey(env),
      fromBase64Url(signature),
      encoder.encode(value)
    );
  } catch {
    return false;
  }
}

async function verifyPassword(password, env) {
  if (env.PORTFOLIO_PASSWORD) {
    const key = await crypto.subtle.importKey(
      "raw",
      encoder.encode(env.SESSION_SECRET),
      { name: "HMAC", hash: "SHA-256" },
      false,
      ["sign"]
    );
    const candidate = await crypto.subtle.sign("HMAC", key, encoder.encode(password));
    const expected = await crypto.subtle.sign("HMAC", key, encoder.encode(env.PORTFOLIO_PASSWORD));
    return equalBytes(new Uint8Array(candidate), new Uint8Array(expected));
  }

  const configuredHash = env.PASSWORD_HASH || "";
  const fields = configuredHash.split("$");
  if (fields.length !== 5 || fields[0] !== "pbkdf2" || fields[1] !== "sha256") return false;

  const iterations = Number(fields[2]);
  if (!Number.isSafeInteger(iterations) || iterations < 100000) return false;

  try {
    const passwordKey = await crypto.subtle.importKey("raw", encoder.encode(password), "PBKDF2", false, ["deriveBits"]);
    const result = await crypto.subtle.deriveBits({
      name: "PBKDF2",
      hash: "SHA-256",
      salt: fromBase64Url(fields[3]),
      iterations
    }, passwordKey, 256);
    return equalBytes(new Uint8Array(result), fromBase64Url(fields[4]));
  } catch {
    return false;
  }
}

function equalBytes(left, right) {
  if (left.length !== right.length) return false;
  let difference = 0;
  for (let index = 0; index < left.length; index += 1) {
    difference |= left[index] ^ right[index];
  }
  return difference === 0;
}

function toBase64Url(bytes) {
  let binary = "";
  bytes.forEach((byte) => {
    binary += String.fromCharCode(byte);
  });
  return btoa(binary).replaceAll("+", "-").replaceAll("/", "_").replace(/=+$/, "");
}

function fromBase64Url(value) {
  const padded = value.replaceAll("-", "+").replaceAll("_", "/")
    + "=".repeat((4 - (value.length % 4)) % 4);
  return Uint8Array.from(atob(padded), (character) => character.charCodeAt(0));
}

function escapeHtml(value) {
  return value.replace(/[&<>"']/g, (character) => ({
    "&": "&amp;",
    "<": "&lt;",
    ">": "&gt;",
    "\"": "&quot;",
    "'": "&#39;"
  }[character]));
}

function gatePage(title = "Pablo Boerr - Private Portfolio", error = "") {
  const feedback = error
    ? `<p class="gate-error" role="alert">${escapeHtml(error)}</p>`
    : '<p class="gate-error" aria-live="polite"></p>';
  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>${escapeHtml(title)}</title>
  <link rel="stylesheet" href="/styles.css">
</head>
<body class="gate-body">
  <main class="gate">
    <div class="mark" aria-hidden="true"></div>
    <p class="eyebrow">Pablo Boerr</p>
    <h1>Private portfolio</h1>
    <p class="gate-copy">Enter the password shared with you to continue.</p>
    <form action="/login" method="post" class="gate-form">
      <label for="password">Password</label>
      <div class="input-row">
        <input id="password" name="password" type="password" required autocomplete="off" autofocus>
        <button type="submit">Enter</button>
      </div>
      ${feedback}
    </form>
  </main>
</body>
</html>`;
}

function portfolioPage() {
  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>Pablo Boerr - Portfolio</title>
  <link rel="stylesheet" href="/styles.css">
</head>
<body>
  <header class="header">
    <span class="mark" aria-hidden="true"></span>
    <div class="actions">
      <a href="mailto:pabloboerr@gmail.com?subject=Hello%20Pablo">Contact</a>
      <form action="/logout" method="post"><button class="text-button" type="submit">Lock</button></form>
    </div>
  </header>
  <main class="portfolio">
    <section class="intro">
      <p class="eyebrow">Pablo J Boerr</p>
      <h1>Product Designer</h1>
      <p class="lede">I design AI-driven tools that make complex systems feel intuitive. Currently at OpenAI. Previously at Shopify, where I led data products and analytics platforms from concept to release.</p>
    </section>
    <section class="case-study" aria-label="Featured work">
      <div class="case-meta">
        <span>Selected work</span>
        <span>01</span>
      </div>
      <div class="case-grid">
        <div class="case-copy">
          <p class="eyebrow">Shopify</p>
          <h2>Analytics</h2>
          <p>Shopify Analytics helps merchants move from raw data to clear decisions. Over four years as Staff Designer, I owned the overhaul of the analytics experience with product, engineering, and research.</p>
        </div>
        <figure>
          <img src="/media/sales-analytics-mobile.png" alt="Mobile Shopify Analytics sales overview screen">
        </figure>
      </div>
    </section>
  </main>
</body>
</html>`;
}
