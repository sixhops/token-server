# Security Review: Token Server

**Review date:** 2025  
**Scope:** Authentication, JWT handling, input validation, error handling, configuration, and operational security.

---

## Executive Summary

The application uses solid foundations (Helmet, bcrypt, rate limiting, generic error messages for auth). Several improvements are recommended to harden configuration, prevent information leakage, and align with production best practices.

---

## Critical

### 1. JWT secret not validated at startup

**Location:** `server.ts`, `middleware/jwtAuth.ts`, `routes/auth.ts`

**Issue:** `process.env.JWT_SECRET` is used without checks. If it is missing or empty, the server still starts and JWT signing/verification may use a weak or undefined secret, leading to token forgery.

**Recommendation:** Fail fast at startup if `JWT_SECRET` is missing or too short.

```ts
// At startup (e.g. server.ts after dotenv)
const JWT_SECRET = process.env.JWT_SECRET;
if (!JWT_SECRET || JWT_SECRET.length < 32) {
  console.error('Fatal: JWT_SECRET must be set and at least 32 characters.');
  process.exit(1);
}
```

Use a single validated secret (e.g. from a shared config module) everywhere instead of reading `process.env.JWT_SECRET` in multiple places.

---

### 2. Error objects sent to clients

**Location:** `routes/auth.ts` (signup catch, `/me/from/token` catch)

**Issue:** Responses include `error: err` or `error: e`. Error objects can expose stack traces, file paths, and database/validation details.

**Recommendation:** Never send raw `Error` instances to the client. Log errors server-side and return a generic message.

```ts
// Instead of:
res.json({ ..., error: err });

// Do:
console.error('Signup error:', err);  // or use a logger
res.status(500).json({
  type: 'db_error',
  status: 500,
  message: 'Something went wrong. Please try again later.',
});
```

---

## High

### 3. No explicit JWT algorithm

**Location:** `routes/auth.ts` (jwt.sign), `middleware/jwtAuth.ts` (jwt.verify)

**Issue:** Relying on library defaults for algorithm can be risky (e.g. if a dependency change ever allowed `alg: "none"` or a weak algorithm).

**Recommendation:** Explicitly set and verify algorithm (e.g. HS256 for symmetric secret).

```ts
const JWT_OPTIONS = { algorithm: 'HS256' as const, expiresIn: ONE_DAY_S };
jwt.sign(payload, secret, JWT_OPTIONS);
jwt.verify(token, secret, { algorithms: ['HS256'] });
```

---

### 4. No global or API-wide rate limiting

**Location:** `server.ts`

**Issue:** Only `/auth/login` and `/auth/signup` are rate-limited. Other routes (e.g. `/auth/me/from/token`, `/locked/*`, static/catch-all) can be hammered for DoS or abuse.

**Recommendation:** Add a global rate limiter (e.g. 100–200 req/min per IP) and keep stricter limits on auth routes. Consider a separate, stricter limit for `/auth/me/from/token` if it is expensive.

---

### 5. MongoDB query injection / type abuse

**Location:** `routes/auth.ts` – `User.findOne({ email: req.body.email })`, `User.findById(payload._id)`

**Issue:** If `req.body.email` is an object (e.g. `{ $gt: "" }`), it could be used as a query operator. Similarly, `payload._id` from the token could be non-string and affect behavior.

**Recommendation:** Validate and normalize inputs before using in queries.

```ts
const email = typeof req.body.email === 'string' ? req.body.email.trim() : '';
if (!email || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
  return res.status(400).json({ type: 'auth_error', message: 'Invalid email.' });
}
// then User.findOne({ email })
```

For `findById`, ensure `payload._id` is a string (or convert to ObjectId once and validate format).

---

### 6. Token in request body for `/me/from/token`

**Location:** `routes/auth.ts` – `req.body.token`

**Issue:** Sending the JWT in the POST body is less secure than in the `Authorization` header: body can be logged by proxies, and it encourages storing tokens in places that are more exposed.

**Recommendation:** Prefer `Authorization: Bearer <token>` for `/me/from/token` (and all token-based auth). If body is kept for legacy clients, support both and prefer the header when present.

---

## Medium

### 7. CORS not configured

**Location:** `server.ts`

**Issue:** No CORS middleware. Default behavior depends on the client; in production, any origin could call the API if the browser allows it, increasing risk of misuse or confusion.

**Recommendation:** Add `cors` and restrict origins in production.

```ts
import cors from 'cors';
app.use(cors({
  origin: process.env.NODE_ENV === 'production'
    ? (process.env.ALLOWED_ORIGINS?.split(',') ?? [])
    : true,
  credentials: true,
}));
```

---

### 8. MongoDB connection string and auth

**Location:** `server.ts` – `mongoose.connect("mongodb://localhost/jwtAuth")`

**Issue:** Hardcoded local DB with no authentication. In production this would expose data and violate least privilege.

**Recommendation:** Use an environment variable (e.g. `MONGODB_URI`) and ensure the URI includes authentication and, in production, TLS. Do not commit real URIs.

---

### 9. JWT payload contents

**Location:** `routes/auth.ts` – `jwt.sign(user.toObject(), ...)`

**Issue:** Token payload is the full `toObject()` result. The User schema’s `toObject` transform correctly omits the password; if that transform is ever changed or bypassed, passwords could be embedded in tokens.

**Recommendation:** Explicitly build a minimal payload (e.g. `{ _id, email }` or sub only) for signing, and resolve full user from DB when needed. This also keeps tokens smaller and limits exposure.

---

### 10. Locked route POST bypass

**Location:** `server.ts` – `unless: (req) => req.method === "POST"`

**Issue:** All POST requests to `/locked/*` skip JWT verification. Currently `/locked` only defines GET `/test`, but any future POST on `/locked` would be unauthenticated by default.

**Recommendation:** Only skip verification for specific paths or methods that are intended to be public (e.g. a single callback URL). Avoid blanket “skip all POST” for the whole `/locked` mount.

---

## Low / Best practices

### 11. Password length and bcrypt

**Location:** `models/User.ts` – password maxlength 99; bcrypt rounds 12

**Note:** bcrypt effectively truncates at 72 bytes. Allowing 99 characters is fine for UX; ensure you don’t rely on “full” password beyond 72 bytes for any security property. Rounds 12 is good.

---

### 12. Input validation and sanitization

**Location:** `routes/auth.ts` – signup/login body

**Recommendation:** Add explicit validation (e.g. express-validator or zod): email format, name length/sanitization, password length and complexity if required. Reject invalid payloads with 400 and generic messages. This reduces NoSQL/operator injection and bad data.

---

### 13. HTTPS and secure cookies

**Location:** Application layer

**Recommendation:** In production, run behind a reverse proxy (e.g. nginx) with TLS. If you later use cookies (e.g. refresh tokens), set `Secure`, `HttpOnly`, and `SameSite` appropriately.

---

### 14. Logging and monitoring

**Recommendation:** Add structured logging (with request id, no passwords or tokens). Log auth failures and rate-limit hits. Consider alerting on spikes or repeated failures.

---

## Positive findings

- **Helmet** in use for security headers.
- **bcrypt** with cost 12 for password hashing.
- **Rate limiting** on login and signup.
- **Unified auth messages** (“Email or password is incorrect”) to avoid user enumeration.
- **Password excluded** from User `toObject` used in JWT.
- **Generic error messages** in many places (except where raw `error` is still returned).

---

## Summary table

| Priority  | Item                          | Action                                      |
|----------|-------------------------------|---------------------------------------------|
| Critical | JWT secret not validated       | Validate at startup; use single config      |
| Critical | Error objects in responses     | Remove; log server-side; generic message    |
| High     | JWT algorithm not fixed        | Use e.g. `algorithm: 'HS256'` and verify    |
| High     | No global rate limit           | Add API-wide rate limiter                   |
| High     | Query injection / type abuse    | Validate email and _id before DB use        |
| High     | Token in body                  | Prefer Authorization header                 |
| Medium   | CORS                           | Configure allowed origins in production     |
| Medium   | MongoDB URI and auth           | Env var; auth and TLS in production        |
| Medium   | JWT payload minimal             | Sign minimal claims; load user from DB      |
| Medium   | Locked POST bypass             | Narrow “unless” to specific public routes   |

Implementing the critical and high items will materially improve the security posture of the token server.
