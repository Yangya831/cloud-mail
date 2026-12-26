import app from '../hono/hono';
import { serveProtectedObject } from '../security/hardening';

app.get('/oss/*', async (c) => {
	const key = c.req.path.split('/oss/')[1];
	return serveProtectedObject(c.req.raw, c.env, key);
});


