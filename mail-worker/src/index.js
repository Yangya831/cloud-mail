import app from './hono/webs';
import { email } from './email/email';
import userService from './service/user-service';
import verifyRecordService from './service/verify-record-service';
import emailService from './service/email-service';
import r2Service from './service/r2-service';
import oauthService from './service/oauth-service';
import analysisService from './service/analysis-service';
import { handleWsUpgrade } from './websocket/connect';
import proxyService from './service/proxy-service';
import {
	applySecurityHeaders,
	getAuthUserFromRequest,
	serveProtectedObject
} from './security/hardening';
export { MailHub } from './websocket/hub'; // Durable Object 必须从 Worker 入口导出
export default {
	 async fetch(req, env, ctx) {

		const url = new URL(req.url)

		// WebSocket：浏览器连 /realtime，转到 MailHub Durable Object
		if (url.pathname === '/realtime') {
			return handleWsUpgrade(req, env);
		}

		// 邮件图片代理：校验登录态与邮件归属后，由 Worker 代拉图片。
		if (url.pathname === '/proxy') {
			const user = await getAuthUserFromRequest(req, env);
			if (!user) {
				return applySecurityHeaders(new Response('Unauthorized', { status: 401 }), { isPrivate: true });
			}
			const resp = await proxyService.fetchImage({ env }, url.searchParams, user);
			return applySecurityHeaders(resp, { isPrivate: true });
		}

		if (url.pathname.startsWith('/api/')) {
			url.pathname = url.pathname.replace('/api', '')
			req = new Request(url.toString(), req)
			const resp = await app.fetch(req, env, ctx);
			return applySecurityHeaders(resp, { isPrivate: true });
		}

		if (url.pathname.startsWith('/oss/')) {
			const key = url.pathname.slice('/oss/'.length);
			const resp = await serveProtectedObject(req, env, key);
			return applySecurityHeaders(resp);
		}

		 if (['/static/','/attachments/'].some(p => url.pathname.startsWith(p))) {
			 const resp = await serveProtectedObject(req, env, url.pathname.substring(1));
			 return applySecurityHeaders(resp);
		 }

		const resp = await env.assets.fetch(req);
		return applySecurityHeaders(resp);
	},
	email: email,
	async scheduled(c, env, ctx) {
		if (c.cron === '*/30 * * * *') {
			await analysisService.refreshEchartsCache({ env })
			return;
		}

		await verifyRecordService.clearRecord({ env })
		await userService.resetDaySendCount({ env })
		await emailService.completeReceiveAll({ env })
		await emailService.autoClean({ env })
		await analysisService.refreshEchartsCache({ env })
		await oauthService.clearNoBindOathUser({ env })
	},
};
