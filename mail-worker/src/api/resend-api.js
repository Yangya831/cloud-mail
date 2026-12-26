import resendService from '../service/resend-service';
import app from '../hono/hono';
import { verifyResendWebhook } from '../utils/security-utils';

app.post('/webhooks', async (c) => {
	try {
		const rawBody = await c.req.text();
		const valid = await verifyResendWebhook(c.req.raw, rawBody, c.env.resend_webhook_secret);
		if (!valid) {
			return c.text('Invalid webhook signature', 401);
		}
		await resendService.webhooks(c, JSON.parse(rawBody));
		return c.text('success', 200);
	} catch (e) {
		console.error('Resend webhook error:', e);
		return c.text('Webhook processing failed', 500);
	}
});
