import JwtUtils from '../utils/jwt-utils';
import { extractTokenFromRequest } from '../utils/security-utils';

const userContext = {
	getUserId(c) {
		return c.get('user').userId;
	},

	getUser(c) {
		return c.get('user');
	},

	async getToken(c) {
		const jwt = extractTokenFromRequest(c.req.raw);
		const result = await JwtUtils.verifyToken(c, jwt);
		return result?.token;
	},
};
export default userContext;
