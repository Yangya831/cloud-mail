import constant from '../const/constant.js';

export const SESSION_COOKIE_NAME = 'cm_session';

const ALLOWED_PUBLIC_PREFIXES = [
	constant.ATTACHMENT_PREFIX,
	constant.BACKGROUND_PREFIX
];

const SVIX_MAX_AGE_SECONDS = 300;
const encoder = new TextEncoder();

export const MAIN_APP_CSP = [
	"default-src 'self'",
	"script-src 'self' 'unsafe-inline' https://challenges.cloudflare.com",
	"style-src 'self' 'unsafe-inline'",
	"img-src 'self' data: blob:",
	"font-src 'self' data:",
	"connect-src 'self' wss: https://challenges.cloudflare.com",
	"frame-src 'self' https://challenges.cloudflare.com",
	"child-src 'self' blob: https://challenges.cloudflare.com",
	"frame-ancestors 'none'",
	"object-src 'none'",
	"base-uri 'self'",
	"form-action 'self'"
].join('; ');

export function normalizeObjectKey(rawKey) {
	if (typeof rawKey !== 'string' || !rawKey) {
		return null;
	}
	let key;
	try {
		key = decodeURIComponent(rawKey);
	} catch {
		return null;
	}
	if (!key || key.startsWith('/') || key.includes('//') || key.includes('\\') || key.includes('..') || key.includes(':')) {
		return null;
	}
	if (/[\x00-\x1f\x7f]/.test(key)) {
		return null;
	}
	return key;
}

export function isSafePublicObjectKey(rawKey) {
	const key = normalizeObjectKey(rawKey);
	if (!key) {
		return false;
	}
	return ALLOWED_PUBLIC_PREFIXES.some(prefix => key.startsWith(prefix) && key.length > prefix.length);
}

export function isBackgroundKey(rawKey) {
	const key = normalizeObjectKey(rawKey);
	return !!key && key.startsWith(constant.BACKGROUND_PREFIX) && key.length > constant.BACKGROUND_PREFIX.length;
}

export function isAttachmentKey(rawKey) {
	const key = normalizeObjectKey(rawKey);
	return !!key && key.startsWith(constant.ATTACHMENT_PREFIX) && key.length > constant.ATTACHMENT_PREFIX.length;
}

export function timingSafeEqual(a, b) {
	const bufA = a instanceof Uint8Array ? a : encoder.encode(String(a ?? ''));
	const bufB = b instanceof Uint8Array ? b : encoder.encode(String(b ?? ''));
	const len = Math.max(bufA.length, bufB.length);
	let diff = bufA.length ^ bufB.length;
	for (let i = 0; i < len; i++) {
		diff |= (bufA[i] || 0) ^ (bufB[i] || 0);
	}
	return diff === 0;
}

export function parseCookie(cookieHeader, name) {
	if (!cookieHeader || !name) {
		return null;
	}
	const prefix = `${name}=`;
	const parts = cookieHeader.split(';');
	for (const part of parts) {
		const trimmed = part.trim();
		if (trimmed.startsWith(prefix)) {
			const value = trimmed.slice(prefix.length).trim();
			return value || null;
		}
	}
	return null;
}

export function isHttpsRequest(req) {
	try {
		return new URL(req.url).protocol === 'https:';
	} catch {
		return true;
	}
}

export function buildSessionCookie(req, token, maxAge = constant.TOKEN_EXPIRE) {
	const attrs = [
		`${SESSION_COOKIE_NAME}=${token}`,
		'Path=/',
		'HttpOnly',
		'SameSite=Strict',
		`Max-Age=${maxAge}`
	];
	if (isHttpsRequest(req)) {
		attrs.push('Secure');
	}
	return attrs.join('; ');
}

export function clearSessionCookie(req) {
	return buildSessionCookie(req, '', 0);
}

export function extractTokenFromRequest(req) {
	const headerToken = req.headers.get(constant.TOKEN_HEADER);
	if (headerToken && headerToken !== 'null' && headerToken !== 'undefined') {
		return headerToken.trim();
	}
	return parseCookie(req.headers.get('Cookie'), SESSION_COOKIE_NAME);
}

function decodeBase64ToBytes(b64) {
	try {
		const binary = atob(b64);
		const bytes = new Uint8Array(binary.length);
		for (let i = 0; i < binary.length; i++) {
			bytes[i] = binary.charCodeAt(i);
		}
		return bytes;
	} catch {
		return null;
	}
}

function bytesToBase64(bytes) {
	let binary = '';
	for (let i = 0; i < bytes.length; i++) {
		binary += String.fromCharCode(bytes[i]);
	}
	return btoa(binary);
}

export async function verifyResendWebhook(req, rawBody, secret, nowSeconds = Math.floor(Date.now() / 1000)) {
	if (!secret || typeof secret !== 'string' || !secret.trim()) {
		return false;
	}
	const svixId = req.headers.get('svix-id') || req.headers.get('webhook-id');
	const svixTimestamp = req.headers.get('svix-timestamp') || req.headers.get('webhook-timestamp');
	const svixSignature = req.headers.get('svix-signature') || req.headers.get('webhook-signature');

	if (!svixId || !svixTimestamp || !svixSignature) {
		return false;
	}
	if (!/^\d+$/.test(svixTimestamp)) {
		return false;
	}
	const ts = Number(svixTimestamp);
	if (!Number.isSafeInteger(ts) || Math.abs(nowSeconds - ts) > SVIX_MAX_AGE_SECONDS) {
		return false;
	}

	const trimmedSecret = secret.trim();
	const rawSecretPart = trimmedSecret.startsWith('whsec_') ? trimmedSecret.slice('whsec_'.length) : trimmedSecret;
	const secretBytes = decodeBase64ToBytes(rawSecretPart);
	if (!secretBytes || secretBytes.length === 0) {
		return false;
	}

	const key = await crypto.subtle.importKey(
		'raw',
		secretBytes,
		{ name: 'HMAC', hash: 'SHA-256' },
		false,
		['sign']
	);
	const payload = `${svixId}.${svixTimestamp}.${rawBody}`;
	const sigBuffer = await crypto.subtle.sign('HMAC', key, encoder.encode(payload));
	const expectedSig = bytesToBase64(new Uint8Array(sigBuffer));

	const signatures = svixSignature.trim().split(/\s+/);
	for (const entry of signatures) {
		const [version, sig] = entry.split(',');
		if (version === 'v1' && sig && timingSafeEqual(expectedSig, sig)) {
			return true;
		}
	}
	return false;
}

export function applySecurityHeaders(resp, { isPrivate = false } = {}) {
	if (!resp || resp.status === 101 || resp.webSocket) {
		return resp;
	}
	const headers = new Headers(resp.headers);
	if (!headers.has('X-Content-Type-Options')) {
		headers.set('X-Content-Type-Options', 'nosniff');
	}
	if (!headers.has('X-Frame-Options')) {
		headers.set('X-Frame-Options', 'DENY');
	}
	if (!headers.has('Referrer-Policy')) {
		headers.set('Referrer-Policy', 'no-referrer');
	}
	if (!headers.has('Strict-Transport-Security')) {
		headers.set('Strict-Transport-Security', 'max-age=31536000; includeSubDomains');
	}
	if (!headers.has('Permissions-Policy')) {
		headers.set('Permissions-Policy', 'camera=(), microphone=(), geolocation=()');
	}
	const contentType = (headers.get('Content-Type') || '').toLowerCase();
	if (contentType.includes('text/html') && !headers.has('Content-Security-Policy')) {
		headers.set('Content-Security-Policy', MAIN_APP_CSP);
	}
	if (isPrivate && !headers.has('Cache-Control')) {
		headers.set('Cache-Control', 'private, no-store');
	}
	return new Response(resp.body, {
		status: resp.status,
		statusText: resp.statusText,
		headers
	});
}
