import { timingSafeEqual } from './security-utils.js';

const encoder = new TextEncoder();
const PBKDF2_PREFIX = 'pbkdf2$';
const PBKDF2_ITERATIONS = 100000;

const saltHashUtils = {

	generateSalt(length = 16) {
		const array = new Uint8Array(length);
		crypto.getRandomValues(array);
		return btoa(String.fromCharCode(...array));
	},

	isPbkdf2Hash(storedHash) {
		return typeof storedHash === 'string' && storedHash.startsWith(PBKDF2_PREFIX);
	},

	async hashPassword(password) {
		const salt = this.generateSalt();
		const hash = await this.genPbkdf2Hash(password, salt);
		return { salt, hash };
	},

	async genPbkdf2Hash(password, salt) {
		const keyMaterial = await crypto.subtle.importKey(
			'raw',
			encoder.encode(String(password)),
			{ name: 'PBKDF2' },
			false,
			['deriveBits']
		);
		const derivedBits = await crypto.subtle.deriveBits(
			{
				name: 'PBKDF2',
				salt: encoder.encode(String(salt)),
				iterations: PBKDF2_ITERATIONS,
				hash: 'SHA-256'
			},
			keyMaterial,
			256
		);
		const hashArray = Array.from(new Uint8Array(derivedBits));
		return PBKDF2_PREFIX + btoa(String.fromCharCode(...hashArray));
	},

	async genHashPassword(password, salt) {
		const data = encoder.encode(salt + password);
		const hashBuffer = await crypto.subtle.digest('SHA-256', data);
		const hashArray = Array.from(new Uint8Array(hashBuffer));
		return btoa(String.fromCharCode(...hashArray));
	},

	async verifyPassword(inputPassword, salt, storedHash) {
		if (!storedHash || typeof storedHash !== 'string') {
			return false;
		}
		if (this.isPbkdf2Hash(storedHash)) {
			const hash = await this.genPbkdf2Hash(inputPassword, salt);
			return timingSafeEqual(hash, storedHash);
		}
		const legacyHash = await this.genHashPassword(inputPassword, salt);
		return timingSafeEqual(legacyHash, storedHash);
	},

	genRandomPwd(length = 16) {
		const chars = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789!@#$%^&*';
		const randomBytes = new Uint8Array(length);
		crypto.getRandomValues(randomBytes);
		let result = '';
		for (let i = 0; i < length; i++) {
			result += chars.charAt(randomBytes[i] % chars.length);
		}
		return result;
	}
};

export default saltHashUtils;
