import app from '../hono/hono';
import result from "../model/result";
import oauthService from "../service/oauth-service";
import { buildSessionCookie } from '../utils/security-utils';

function attachOauthCookie(c, loginInfo) {
	if (loginInfo?.token) {
		c.header('Set-Cookie', buildSessionCookie(c.req.raw, loginInfo.token));
	}
}

app.post('/oauth/linuxDo/login', async (c) => {
	const loginInfo = await oauthService.linuxDoLogin(c, await c.req.json());
	attachOauthCookie(c, loginInfo);
	return c.json(result.ok(loginInfo))
});

app.post('/oauth/github/login', async (c) => {
	const loginInfo = await oauthService.githubLogin(c, await c.req.json());
	attachOauthCookie(c, loginInfo);
	return c.json(result.ok(loginInfo))
});

app.post('/oauth/google/login', async (c) => {
	const loginInfo = await oauthService.googleLogin(c, await c.req.json());
	attachOauthCookie(c, loginInfo);
	return c.json(result.ok(loginInfo))
});

app.put('/oauth/bindUser', async (c) => {
	const loginInfo = await oauthService.bindUser(c, await c.req.json());
	attachOauthCookie(c, loginInfo);
	return c.json(result.ok(loginInfo))
})
