import app from '../hono/hono';
import loginService from '../service/login-service';
import result from '../model/result';
import userContext from '../security/user-context';
import { buildSessionCookie, clearSessionCookie } from '../utils/security-utils';

app.post('/login', async (c) => {
	const token = await loginService.login(c, await c.req.json());
	c.header('Set-Cookie', buildSessionCookie(c.req.raw, token));
	return c.json(result.ok({ token: token }));
});

app.post('/register', async (c) => {
	const jwt = await loginService.register(c, await c.req.json());
	return c.json(result.ok(jwt));
});

app.delete('/logout', async (c) => {
	await loginService.logout(c, userContext.getUserId(c));
	c.header('Set-Cookie', clearSessionCookie(c.req.raw));
	return c.json(result.ok());
});

