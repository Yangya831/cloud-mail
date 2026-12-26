import { and, eq } from 'drizzle-orm';
import constant from '../const/constant';
import KvConst from '../const/kv-const';
import orm from '../entity/orm';
import { att } from '../entity/att';
import jwtUtils from '../utils/jwt-utils';
import permService from '../service/perm-service';
import r2Service from '../service/r2-service';
import {
	applySecurityHeaders,
	buildSessionCookie,
	clearSessionCookie,
	extractTokenFromRequest,
	isAttachmentKey,
	isBackgroundKey,
	isSafePublicObjectKey,
	normalizeObjectKey,
	timingSafeEqual,
	verifyResendWebhook
} from '../utils/security-utils';

export {
	applySecurityHeaders,
	buildSessionCookie,
	clearSessionCookie,
	extractTokenFromRequest,
	isAttachmentKey,
	isBackgroundKey,
	isSafePublicObjectKey,
	normalizeObjectKey,
	timingSafeEqual,
	verifyResendWebhook
};

export async function getAuthUserFromRequest(req, env) {
	const jwt = extractTokenFromRequest(req);
	if (!jwt) {
		return null;
	}
	const result = await jwtUtils.verifyToken({ env }, jwt);
	if (!result || result.gen !== constant.AUTH_GEN || !result.userId || !result.token) {
		return null;
	}
	const authInfo = await env.kv.get(KvConst.AUTH_INFO + result.userId, { type: 'json' });
	if (!authInfo?.tokens?.includes(result.token) || !authInfo.user) {
		return null;
	}
	return authInfo.user;
}

export async function hasAllEmailPerm(env, user) {
	if (!user?.userId) {
		return false;
	}
	if (env.admin && user.email === env.admin) {
		return true;
	}
	const permKeys = await permService.userPermKeys({ env }, user.userId);
	return permKeys.includes('all-email:query');
}

export async function canAccessAttachment(env, user, key) {
	if (!user?.userId || !isAttachmentKey(key)) {
		return false;
	}
	if (await hasAllEmailPerm(env, user)) {
		return true;
	}
	const match = await orm({ env })
		.select({ attId: att.attId })
		.from(att)
		.where(and(eq(att.key, key), eq(att.userId, user.userId)))
		.limit(1)
		.get();
	return !!match;
}

export async function serveProtectedObject(req, env, rawKey) {
	const key = normalizeObjectKey(rawKey);
	if (!key || !isSafePublicObjectKey(key)) {
		return new Response('Not Found', { status: 404 });
	}

	if (isBackgroundKey(key)) {
		const resp = await r2Service.toObjResp({ env }, key);
		return resp || new Response('Not Found', { status: 404 });
	}

	const user = await getAuthUserFromRequest(req, env);
	if (!user) {
		return new Response('Unauthorized', { status: 401 });
	}

	const allowed = await canAccessAttachment(env, user, key);
	if (!allowed) {
		return new Response('Forbidden', { status: 403 });
	}

	const resp = await r2Service.toObjResp({ env }, key);
	if (!resp) {
		return new Response('Not Found', { status: 404 });
	}

	const headers = new Headers(resp.headers);
	headers.set('Cache-Control', 'private, max-age=3600');
	return new Response(resp.body, {
		status: resp.status,
		statusText: resp.statusText,
		headers
	});
}
