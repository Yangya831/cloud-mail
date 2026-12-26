import test from 'node:test';
import assert from 'node:assert/strict';
import {
	applySecurityHeaders,
	buildSessionCookie,
	clearSessionCookie,
	extractTokenFromRequest,
	isAttachmentKey,
	isBackgroundKey,
	isSafePublicObjectKey,
	normalizeObjectKey,
	parseCookie,
	timingSafeEqual,
	verifyResendWebhook
} from '../src/utils/security-utils.js';
import cryptoUtils from '../src/utils/crypto-utils.js';

const encoder = new TextEncoder();

async function signSvix(secret, svixId, svixTimestamp, body) {
	const rawPart = secret.startsWith('whsec_') ? secret.slice('whsec_'.length) : secret;
	const binary = atob(rawPart);
	const secretBytes = Uint8Array.from(binary, c => c.charCodeAt(0));
	const key = await crypto.subtle.importKey(
		'raw',
		secretBytes,
		{ name: 'HMAC', hash: 'SHA-256' },
		false,
		['sign']
	);
	const sig = await crypto.subtle.sign('HMAC', key, encoder.encode(`${svixId}.${svixTimestamp}.${body}`));
	const b64 = btoa(String.fromCharCode(...new Uint8Array(sig)));
	return `v1,${b64}`;
}

test('object key whitelist blocks KV internal keys and path traversal', () => {
	const blocked = [
		'',
		'setting:',
		'setting%3A',
		'auth-uid:1',
		'auth-uid%3a1',
		'public_key:',
		'send_day_count:2026-12-26',
		'analysis_echarts:1',
		'../setting:',
		'attachments/../setting:',
		'attachments/%2e%2e/setting:',
		'attachments/',
		'static/background/',
		'/attachments/abc.png',
		'attachments/a\\b.png',
		'attachments/a\x00b.png',
		'static/other/file.js',
		'%E0%A4%A'
	];
	for (const key of blocked) {
		assert.equal(isSafePublicObjectKey(key), false, `expected blocked: ${key}`);
	}

	assert.equal(isSafePublicObjectKey('attachments/deadbeef1234.pdf'), true);
	assert.equal(isAttachmentKey('attachments/deadbeef1234.pdf'), true);
	assert.equal(isBackgroundKey('attachments/deadbeef1234.pdf'), false);

	assert.equal(isSafePublicObjectKey('static/background/abc123.webp'), true);
	assert.equal(isBackgroundKey('static/background/abc123.webp'), true);
	assert.equal(isAttachmentKey('static/background/abc123.webp'), false);
	assert.equal(normalizeObjectKey('attachments/hello%20world.png'), 'attachments/hello world.png');
});

test('Resend Svix webhook verification enforces fail-closed signature and timestamp', async () => {
	const secret = 'whsec_' + btoa('super-secret-webhook-key-32bytes');
	const body = JSON.stringify({ type: 'email.delivered', data: { email_id: 'em_123' } });
	const now = 1766745600;
	const svixId = 'msg_abc123';
	const sig = await signSvix(secret, svixId, String(now), body);

	const validReq = new Request('https://mail.joenjoi.com/api/webhooks', {
		method: 'POST',
		headers: {
			'svix-id': svixId,
			'svix-timestamp': String(now),
			'svix-signature': sig
		},
		body
	});
	assert.equal(await verifyResendWebhook(validReq, body, secret, now), true);

	// Multi-signature header (rotation)
	const multiReq = new Request('https://mail.joenjoi.com/api/webhooks', {
		method: 'POST',
		headers: {
			'svix-id': svixId,
			'svix-timestamp': String(now),
			'svix-signature': `v1,invalidSig== ${sig}`
		},
		body
	});
	assert.equal(await verifyResendWebhook(multiReq, body, secret, now), true);

	// Fail closed when secret missing
	assert.equal(await verifyResendWebhook(validReq, body, '', now), false);
	assert.equal(await verifyResendWebhook(validReq, body, undefined, now), false);

	// Tampered body rejected
	assert.equal(await verifyResendWebhook(validReq, body + ' ', secret, now), false);

	// Expired timestamp (> 300s) rejected
	assert.equal(await verifyResendWebhook(validReq, body, secret, now + 301), false);

	// Missing headers rejected
	const bareReq = new Request('https://mail.joenjoi.com/api/webhooks', { method: 'POST', body });
	assert.equal(await verifyResendWebhook(bareReq, body, secret, now), false);
});

test('PBKDF2 password hashing and legacy SHA-256 verification compatibility', async () => {
	const { salt, hash } = await cryptoUtils.hashPassword('StrongPass#2026!');
	assert.equal(cryptoUtils.isPbkdf2Hash(hash), true);
	assert.equal(await cryptoUtils.verifyPassword('StrongPass#2026!', salt, hash), true);
	assert.equal(await cryptoUtils.verifyPassword('WrongPass#2026!', salt, hash), false);

	// Legacy SHA-256 compatibility
	const legacySalt = cryptoUtils.generateSalt();
	const legacyHash = await cryptoUtils.genHashPassword('OldPass123', legacySalt);
	assert.equal(cryptoUtils.isPbkdf2Hash(legacyHash), false);
	assert.equal(await cryptoUtils.verifyPassword('OldPass123', legacySalt, legacyHash), true);
	assert.equal(await cryptoUtils.verifyPassword('BadPass123', legacySalt, legacyHash), false);
});

test('session cookie building, parsing and token extraction fallback', () => {
	const httpsReq = new Request('https://mail.joenjoi.com/api/login');
	const cookie = buildSessionCookie(httpsReq, 'jwt.token.val', 3600);
	assert.match(cookie, /cm_session=jwt\.token\.val/);
	assert.match(cookie, /HttpOnly/);
	assert.match(cookie, /Secure/);
	assert.match(cookie, /SameSite=Strict/);

	const cleared = clearSessionCookie(httpsReq);
	assert.match(cleared, /Max-Age=0/);

	assert.equal(parseCookie('foo=1; cm_session=abc.def.ghi; bar=2', 'cm_session'), 'abc.def.ghi');

	const cookieReq = new Request('https://mail.joenjoi.com/attachments/a.png', {
		headers: { Cookie: 'cm_session=cookie.jwt.token' }
	});
	assert.equal(extractTokenFromRequest(cookieReq), 'cookie.jwt.token');

	const nullHeaderReq = new Request('https://mail.joenjoi.com/api/email/list', {
		headers: { Authorization: 'null', Cookie: 'cm_session=fallback.jwt' }
	});
	assert.equal(extractTokenFromRequest(nullHeaderReq), 'fallback.jwt');

	const headerReq = new Request('https://mail.joenjoi.com/api/email/list', {
		headers: { Authorization: 'header.jwt', Cookie: 'cm_session=cookie.jwt' }
	});
	assert.equal(extractTokenFromRequest(headerReq), 'header.jwt');
});

test('applySecurityHeaders attaches hardening headers and preserves stricter CSP', () => {
	const htmlResp = applySecurityHeaders(new Response('<html></html>', {
		headers: { 'Content-Type': 'text/html; charset=utf-8' }
	}));
	assert.equal(htmlResp.headers.get('X-Content-Type-Options'), 'nosniff');
	assert.equal(htmlResp.headers.get('X-Frame-Options'), 'DENY');
	assert.equal(htmlResp.headers.get('Referrer-Policy'), 'no-referrer');
	assert.match(htmlResp.headers.get('Strict-Transport-Security'), /max-age=31536000/);
	assert.match(htmlResp.headers.get('Content-Security-Policy'), /frame-ancestors 'none'/);

	const sandboxResp = applySecurityHeaders(new Response('<html></html>', {
		headers: {
			'Content-Type': 'text/html',
			'Content-Security-Policy': "default-src 'none'"
		}
	}));
	assert.equal(sandboxResp.headers.get('Content-Security-Policy'), "default-src 'none'");

	const apiResp = applySecurityHeaders(new Response('{}', {
		headers: { 'Content-Type': 'application/json' }
	}), { isPrivate: true });
	assert.equal(apiResp.headers.get('Cache-Control'), 'private, no-store');
	assert.equal(apiResp.headers.get('Content-Security-Policy'), null);
});

test('timingSafeEqual compares accurately', () => {
	assert.equal(timingSafeEqual('abc', 'abc'), true);
	assert.equal(timingSafeEqual('abc', 'abd'), false);
	assert.equal(timingSafeEqual('abc', 'abcd'), false);
});
