import { publicFileHeaders } from '../utils/att-headers';
import { isSafePublicObjectKey, normalizeObjectKey } from '../utils/security-utils';

const kvObjService = {

	async putObj(c, key, content, metadata) {
		const safeKey = normalizeObjectKey(key);
		if (!safeKey || !isSafePublicObjectKey(safeKey)) {
			throw new Error('Invalid object key');
		}
		await c.env.kv.put(safeKey, content, { metadata: metadata });
	},

	async deleteObj(c, keys) {

		if (typeof keys === 'string') {
			keys = [keys];
		}

		const safeKeys = keys
			.map(k => normalizeObjectKey(k))
			.filter(k => k && isSafePublicObjectKey(k));

		if (safeKeys.length === 0) {
			return;
		}

		await Promise.all(safeKeys.map( key => c.env.kv.delete(key)));
	},

	async getObj(c, key) {
		const safeKey = normalizeObjectKey(key);
		if (!safeKey || !isSafePublicObjectKey(safeKey)) {
			return null;
		}
		const obj = await c.env.kv.getWithMetadata(safeKey, { type: "arrayBuffer"});
		if (!obj.value) {
			return null;
		}

		return new Response(obj.value, {
			headers: publicFileHeaders({
				contentType: obj.metadata?.contentType,
				contentDisposition: obj.metadata?.contentDisposition
			})
		});
	},

	async toObjResp(c, key) {

		return await this.getObj(c, key);

	}

};

export default kvObjService;
