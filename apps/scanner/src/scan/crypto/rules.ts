/** apps/scanner/src/scan/crypto/rules.ts — the documented crypto rule pack
 * (add-pqc-readiness-indicators D3/D6; SEC-11/12/13 §5–§6).
 *
 * One rule = `{id, kind, ecosystem, algorithm, severity, re}`:
 *   - `kind` is the source kind (`call-site`, `import`, `jwt-alg`, `tls-config`,
 *     `ssh-config`, `iac-key-spec`, `key-material`, `pqc-use`);
 *   - `severity` routes the finding: `quantum` → SEC-11 classical-only asymmetric,
 *     `pqc` → SEC-11 adoption credit, `red`/`yellow` → SEC-12 (with a `weak` kind),
 *     `info` → SEC-13 only (a direct crypto-primitive call, no weakness implied);
 *   - `algorithm` is a literal or derived from the match.
 * Regex plus context heuristics, no AST and no dependency (D3). Rules that need a
 * security context (`context: 'security'`, MD5/SHA-1) are filtered by the walker.
 */
export const RULE_PACK_VERSION = '1.3';

export type CryptoEcosystem = 'java' | 'js' | 'py' | 'go' | 'csharp' | 'ruby' | 'php' | 'rust';
export type FileFamily = CryptoEcosystem | 'tls-config' | 'ssh-config' | 'iac' | 'config';
export type SourceKind = 'call-site' | 'import' | 'jwt-alg' | 'tls-config' | 'ssh-config' | 'iac-key-spec' | 'key-material' | 'pqc-use' | 'hybrid-component' | 'inventory';
export type Severity = 'quantum' | 'pqc' | 'red' | 'yellow' | 'info';
export type WeakKind = 'broken-hash' | 'broken-cipher' | 'ecb-mode' | 'short-rsa' | 'static-iv' | 'cnsa-strength';

export type CryptoRule = {
  id: string;
  kind: SourceKind;
  /** File families the rule applies to; `any` = every scanned text file. */
  ecosystem: FileFamily | 'any';
  severity: Severity;
  weak?: WeakKind;
  /** Literal algorithm, or a function of the match. */
  algorithm: string | ((m: RegExpExecArray) => string);
  re: RegExp;
  /** MD5/SHA-1: fire only with a security identifier nearby and no suppression. */
  context?: 'security';
  description: string;
};

/** Normalize a Java/JS/… algorithm token to the SEC-11 vocabulary. */
export function asymAlg(token: string): string {
  const t = token.toLowerCase().replace(/[^a-z0-9]/g, '');
  if (t === 'rs' || t === 'ps') return 'RSA'; // JWT RS*/PS* prefixes
  if (t === 'es') return 'ECDSA'; // JWT ES* prefix
  if (t.startsWith('rsa') || t.endsWith('withrsa') || t.includes('rsaoaep') || t.includes('rsassa') || t.includes('rsapss')) return 'RSA';
  if (t.includes('ecdsa')) return 'ECDSA';
  if (t.includes('ecdh') || t === 'ecdhe') return 'ECDH';
  if (t === 'ed25519' || t === 'eddsa') return 'Ed25519';
  if (t === 'ed448') return 'Ed448';
  if (t === 'x25519' || t === 'xdh') return 'X25519';
  if (t === 'x448') return 'X448';
  if (t === 'dsa' || t.endsWith('withdsa')) return 'DSA';
  if (t === 'dh' || t === 'diffiehellman' || t.startsWith('ffdhe') || t === 'dhe') return 'DH';
  if (t === 'ec' || t === 'ecc') return 'EC';
  return token.toUpperCase();
}

/** Normalize a PQC token (ML-KEM, hybrid group names, …). */
export function pqcAlg(token: string): string {
  const t = token.toLowerCase();
  if (/x25519mlkem768|x25519_?kyber768|mlkem768x25519/.test(t)) return 'X25519MLKEM768';
  if (/secp256r1mlkem768/.test(t)) return 'SecP256r1MLKEM768';
  if (/secp384r1mlkem1024/.test(t)) return 'SecP384r1MLKEM1024';
  if (/kyber\d+x25519/.test(t)) return 'X25519MLKEM768';
  if (/x-?wing/.test(t)) return 'X-Wing';
  if (/sntrup761/.test(t)) return 'sntrup761x25519';
  if (/ml[-_]?kem|mlkem|kyber/.test(t)) return 'ML-KEM';
  if (/slh[-_]?dsa|slhdsa|sphincs/.test(t)) return 'SLH-DSA';
  if (/ml[-_]?dsa|mldsa|dilithium/.test(t)) return 'ML-DSA';
  if (/xmss|lms|hss/.test(t)) return 'LMS/XMSS';
  if (/^encapsulate$/.test(t)) return 'ML-KEM';
  if (/oqs|noble\/post-quantum|pqcrypto/.test(t)) return 'PQC-library';
  return token;
}

/** Standardization class of a PQC use (add-pqc-readiness-score D5): `fips` for the NIST-approved families
 * (ML-KEM FIPS 203, ML-DSA FIPS 204, SLH-DSA FIPS 205, LMS/HSS/XMSS SP 800-208, and hybrids with an ML-KEM input),
 * `non-standard` for drafts and unapproved schemes (Kyber/Dilithium drafts, SPHINCS+, X-Wing, sntrup761, FN-DSA, HQC)
 * and for the bare `PQC-library` fallback. Classified from the matched token, never inferred from context. */
export type StdClass = 'fips' | 'non-standard';
export type AlgUse = 'kex' | 'sig' | 'unclassified';

const FIPS_FAMILY = /ml[-_]?kem|mlkem|ml[-_]?dsa|mldsa|slh[-_]?dsa|slhdsa|(?<![a-z])(?:lms|hss|xmss(?:mt)?)(?![a-z])/i;
const NON_FIPS_MARK = /kyber|dilithium|sphincs|draft|x-?wing|sntrup|falcon|fn-?dsa|hqc/i;

export function classifyPqc(token: string): StdClass {
  if (/^encapsulate\W*$/i.test(token.trim().replace(/^(?:crypto\.)/i, ''))) return 'fips';
  if (/(?:^|\W)(?:crypto\.)?encapsulate\(/i.test(token) && !NON_FIPS_MARK.test(token)) return 'fips';
  return FIPS_FAMILY.test(token) && !NON_FIPS_MARK.test(token) ? 'fips' : 'non-standard';
}

/** Named parameter set visible in the matched token (`ML-KEM-768`, `mlkem.GenerateKey1024`, `MlDsa65`, `ML_DSA_87`,
 * an OID-derived `ML-KEM-512`); `null` when none is visible — never defaulted. */
export function pqcParamSet(token: string): string | null {
  const kem = /(?:ml[-_]?kem|mlkem)[^\d\n]{0,32}?(512|768|1024)(?!\d)/i.exec(token);
  if (kem && !/kyber/i.test(token)) return `ML-KEM-${kem[1]}`;
  const dsa = /(?:ml[-_]?dsa|mldsa)[-_]?(44|65|87)(?!\d)/i.exec(token);
  if (dsa) return `ML-DSA-${dsa[1]}`;
  const slh = /slh[-_]?dsa[-_]?(sha2|shake)[-_](\d+)([sf])/i.exec(token);
  if (slh) return `SLH-DSA-${slh[1].toUpperCase()}-${slh[2]}${slh[3].toLowerCase()}`;
  return null;
}

/** Category-5 parameter sets (CNSA 2.0): ML-KEM-1024, ML-DSA-87, and the 256-bit LMS/XMSS variants. */
export function isCategory5(paramSet: string | null, token = ''): boolean {
  if (paramSet === 'ML-KEM-1024' || paramSet === 'ML-DSA-87') return true;
  return /(?:lms|hss|xmss)\w*[-_]?(?:sha256_256|shake256_256|n32|256)/i.test(token);
}

/** Declared use of a classical rule, where its API is unambiguous (D5). Anything not listed is `unclassified`. */
type UseFn = (m: RegExpExecArray) => AlgUse;
const SIG: UseFn = () => 'sig';
const KEX: UseFn = () => 'kex';
export const RULE_USE: Record<string, UseFn> = {
  'java-signature': SIG,
  'java-keyagreement': KEX,
  'java-jwt-lib': SIG,
  'js-ecdh': KEX,
  'js-webcrypto': (m) => (/ECDH|X25519/.test(m[0]) ? 'kex' : /RSA-OAEP/.test(m[0]) ? 'unclassified' : 'sig'),
  'py-ecdh': KEX,
  'go-classical': (m) => (/\.(?:Sign|Verify)\w*\(/.test(m[0]) ? 'sig' : 'unclassified'),
  'go-ecdh': KEX,
  'cs-classical': (m) => (/ECDiffieHellman/.test(m[0]) ? 'kex' : /ECDsa|DSA/.test(m[0]) && !/^RSA/.test(m[0]) ? 'sig' : 'unclassified'),
  'cs-jwt': SIG,
  'rs-classical': (m) => (/signature::/.test(m[0]) ? 'sig' : /agreement::/.test(m[0]) ? 'kex' : 'unclassified'),
  'jwt-asym-alg': SIG,
  'tls-groups': KEX,
  'tls-ciphers-kex': KEX,
};
/** SSH list directives: `KexAlgorithms` is key exchange; host-key / pubkey / CA lists are signatures. */
export function sshUse(directive: string): AlgUse {
  return /^kexalgorithms$/i.test(directive) ? 'kex' : 'sig';
}
export function ruleUse(ruleId: string, m: RegExpExecArray): AlgUse {
  return RULE_USE[ruleId]?.(m) ?? 'unclassified';
}

/** Code identifiers that name a hybrid (classical + ML-KEM) construction (improve-crypto-rule-accuracy D7).
 * Deliberately excludes bare ML-KEM: a file that merely uses ML-KEM is not a hybrid. */
const HYBRID_CODE_SOURCE = String.raw`X25519MLKEM768|SecP256r1MLKEM768|SecP384r1MLKEM1024|X25519Kyber768Draft00|x25519_kyber768|mlkem\d+x25519|x25519mlkem\d+|x-?wing|kyber\d+x25519|sntrup761x25519`;
export const HYBRID_CODE = new RegExp(String.raw`(?<![A-Za-z0-9])(?:${HYBRID_CODE_SOURCE})`, 'i');

/** Hybrid / PQC key-exchange groups (credit key-exchange paths, D3/spec). A line that lists one records adoption
 * and counts no classical group on that line (D8). */
export const HYBRID_GROUP = new RegExp(String.raw`\b(?:X25519MLKEM768|SecP256r1MLKEM768|SecP384r1MLKEM1024|X25519Kyber768Draft00|x25519_kyber768|mlkem768x25519-sha256|sntrup761x25519-sha512(?:@openssh\.com)?|MLKEM(?:512|768|1024)|ML-KEM-(?:512|768|1024))\b|(?<![A-Za-z0-9])(?:mlkem\d+x25519|x25519mlkem\d+|x-?wing|kyber\d+x25519|sntrup761x25519)`, 'i');

/** Classical key-exchange algorithms that a recognised hybrid construction wraps (signatures are never exempted). */
export const HYBRID_KEX_COMPONENTS: ReadonlySet<string> = new Set(['X25519', 'X448', 'ECDH']);

/** Rules for classical groups/curves that a hybrid-group line exempts, in any file family (D8). */
export const HYBRID_LINE_EXEMPT: ReadonlySet<string> = new Set(['tls-groups', 'tls-ciphers-kex', 'p256', 'iac-p256']);

const SHORT_RSA_BITS = '(?:384|512|768|1024|1536)';
const g = (m: RegExpExecArray, i = 1) => m[i] ?? '';
/** First defined capture group (alternations capture into different groups). */
const first = (m: RegExpExecArray) => m.slice(1).find((x) => x != null && x !== '') ?? m[0];

export const CRYPTO_RULES: CryptoRule[] = [
  // ---------------------------------------------------------------- Java / Kotlin
  { id: 'java-keypair', kind: 'call-site', ecosystem: 'java', severity: 'quantum', algorithm: (m) => asymAlg(first(m)), re: /\b(?:KeyPairGenerator|KeyFactory)\.getInstance\(\s*"(RSA|RSASSA-PSS|EC|DSA|DH|DiffieHellman|Ed25519|Ed448|EdDSA|X25519|X448|XDH)"/, description: 'JCA KeyPairGenerator/KeyFactory with a classical algorithm' },
  { id: 'java-signature', kind: 'call-site', ecosystem: 'java', severity: 'quantum', algorithm: (m) => asymAlg(first(m)), re: /\bSignature\.getInstance\(\s*"(?:[A-Za-z0-9]+with)?(RSA|ECDSA|DSA|Ed25519|Ed448|EdDSA|RSASSA-PSS)(?:andMGF1)?"/, description: 'JCA Signature with a classical algorithm' },
  { id: 'java-keyagreement', kind: 'call-site', ecosystem: 'java', severity: 'quantum', algorithm: (m) => asymAlg(first(m)), re: /\bKeyAgreement\.getInstance\(\s*"(ECDH|DH|DiffieHellman|X25519|X448|XDH)"/, description: 'JCA KeyAgreement with a classical algorithm' },
  { id: 'java-rsa-cipher', kind: 'call-site', ecosystem: 'java', severity: 'quantum', algorithm: 'RSA', re: /\bCipher\.getInstance\(\s*"RSA(?:\/|")/, description: 'JCA RSA encryption' },
  { id: 'java-bc-classical', kind: 'call-site', ecosystem: 'java', severity: 'quantum', algorithm: (m) => asymAlg(first(m)), re: /\bnew\s+(RSA|EC|DSA|DH|Ed25519|X25519)(?:KeyPairGenerator|Engine|Signer|BasicAgreement|Agreement)\b/, description: 'BouncyCastle lightweight classical primitive' },
  { id: 'java-jwt-lib', kind: 'jwt-alg', ecosystem: 'java', severity: 'quantum', algorithm: (m) => asymAlg(first(m)), re: /\b(?:SignatureAlgorithm\.|Algorithm\.|JWSAlgorithm\.)(RS|ES|PS)\d{3}\b|\bAlgorithm\.(RSA|ECDSA)\d{3}\(/, description: 'jjwt / java-jwt / nimbus JWT algorithm constant' },
  { id: 'java-pqc', kind: 'pqc-use', ecosystem: 'java', severity: 'pqc', algorithm: (m) => pqcAlg(first(m)), re: /\b(?:KeyPairGenerator|KeyFactory|Signature|KEM|KeyGenerator)\.getInstance\(\s*"(ML-KEM(?:-\d+)?|ML-DSA(?:-\d+)?|SLH-DSA[\w-]*|Kyber\d*|Dilithium\d*|SPHINCS[\w+-]*|LMS|HSS|XMSS(?:MT)?)"|\b(MLKEM|MLDSA|SLHDSA|Kyber|Dilithium|LMS|HSS|XMSS)(?:KeyPairGenerator|Signer|Generator|Extractor|Parameters)\b|\borg\.bouncycastle\.pqc\.\w+\.(mlkem|mldsa|slhdsa|lms|xmss)\b/i, description: 'JCA/BouncyCastle post-quantum primitive' },
  { id: 'java-short-rsa', kind: 'call-site', ecosystem: 'java', severity: 'red', weak: 'short-rsa', algorithm: (m) => `RSA-${g(m)}`, re: new RegExp(`\\.initialize\\(\\s*(${SHORT_RSA_BITS})\\b`), description: 'RSA key generator initialised below 2048 bits (RSA within the window)' },
  { id: 'java-md5', kind: 'call-site', ecosystem: 'java', severity: 'red', weak: 'broken-hash', context: 'security', algorithm: 'MD5', re: /\bMessageDigest\.getInstance\(\s*"MD5"|\bDigestUtils\.md5(?:Hex)?\(|\bHashing\.md5\(/, description: 'MD5 digest' },
  { id: 'java-sha1', kind: 'call-site', ecosystem: 'java', severity: 'red', weak: 'broken-hash', context: 'security', algorithm: 'SHA-1', re: /\bMessageDigest\.getInstance\(\s*"SHA-?1"|\bDigestUtils\.sha1?(?:Hex)?\(|\bHashing\.sha1\(/, description: 'SHA-1 digest' },
  { id: 'java-weak-sig', kind: 'call-site', ecosystem: 'java', severity: 'red', weak: 'broken-hash', algorithm: (m) => (/md5/i.test(g(m)) ? 'MD5' : 'SHA-1'), re: /"(MD5|SHA1)with(?:RSA|ECDSA|DSA)"|"Hmac(MD5|SHA1)"/, description: 'MD5/SHA-1 signature or HMAC algorithm' },
  { id: 'java-des', kind: 'call-site', ecosystem: 'java', severity: 'red', weak: 'broken-cipher', algorithm: (m) => (/ede|triple/i.test(g(m)) ? '3DES' : /rc4|arcfour/i.test(g(m)) ? 'RC4' : 'DES'), re: /\b(?:Cipher|KeyGenerator|SecretKeyFactory)\.getInstance\(\s*"(DES|DESede|TripleDES|RC4|ARCFOUR)(?:\/|")/, description: 'DES / 3DES / RC4 cipher' },
  { id: 'java-ecb', kind: 'call-site', ecosystem: 'java', severity: 'red', weak: 'ecb-mode', algorithm: 'AES-ECB', re: /\bCipher\.getInstance\(\s*"(?:AES|[A-Za-z0-9]+)\/ECB\/|\bCipher\.getInstance\(\s*"AES"\s*\)/, description: 'ECB mode (incl. the JCA "AES" default)' },
  { id: 'java-static-iv', kind: 'call-site', ecosystem: 'java', severity: 'red', weak: 'static-iv', algorithm: 'IV', re: /\bnew\s+(?:IvParameterSpec\(|GCMParameterSpec\(\s*[\w.]+\s*,)\s*(?:new\s+byte\s*\[\s*\]\s*\{|"[^"]*"\.getBytes|[A-Z][A-Z0-9_]*(?:\.getBytes\(\))?\s*[,)])/, description: 'IV/nonce from a literal or constant' },
  { id: 'java-aes128', kind: 'call-site', ecosystem: 'java', severity: 'yellow', weak: 'cnsa-strength', algorithm: 'AES-128', re: /\b(?:keyGen|kg|generator|keyGenerator)\w*\.init\(\s*128\s*[,)]|new\s+SecretKeySpec\([^;]{0,60}\b(?:AES_?128)\b/i, description: 'AES-128 key generation' },
  { id: 'java-sha256-sig', kind: 'call-site', ecosystem: 'java', severity: 'yellow', weak: 'cnsa-strength', algorithm: 'SHA-256', re: /"SHA256with(?:RSA|ECDSA|DSA)(?:andMGF1)?"|"PBKDF2WithHmacSHA256"/, description: 'SHA-256 in a signature or KDF' },
  { id: 'java-primitive', kind: 'call-site', ecosystem: 'java', severity: 'info', algorithm: 'primitive', re: /\b(?:Cipher|Mac|MessageDigest|Signature|KeyGenerator|KeyPairGenerator|KeyAgreement|SecretKeyFactory|KeyFactory|KEM)\.getInstance\(/, description: 'direct JCA primitive call' },

  // ---------------------------------------------------------------- JS / TS
  { id: 'js-keypair', kind: 'call-site', ecosystem: 'js', severity: 'quantum', algorithm: (m) => asymAlg(first(m)), re: /\bgenerateKeyPair(?:Sync)?\(\s*['"`](rsa|rsa-pss|ec|dsa|dh|ed25519|ed448|x25519|x448)['"`]/, description: 'node:crypto generateKeyPair with a classical type' },
  { id: 'js-ecdh', kind: 'call-site', ecosystem: 'js', severity: 'quantum', algorithm: (m) => (/ecdh/i.test(g(m)) ? 'ECDH' : 'DH'), re: /\b(createECDH|createDiffieHellman(?:Group)?|getDiffieHellman)\(/, description: 'node:crypto ECDH / DH' },
  { id: 'js-rsa-encrypt', kind: 'call-site', ecosystem: 'js', severity: 'quantum', algorithm: 'RSA', re: /\b(?:publicEncrypt|privateDecrypt|privateEncrypt|publicDecrypt)\(|\bnew\s+NodeRSA\(/, description: 'RSA encryption (node:crypto / node-rsa)' },
  { id: 'js-webcrypto', kind: 'call-site', ecosystem: 'js', severity: 'quantum', algorithm: (m) => asymAlg(first(m)), re: /\bname\s*:\s*['"`](RSA-OAEP|RSASSA-PKCS1-v1_5|RSA-PSS|ECDSA|ECDH|Ed25519|X25519)['"`]/, description: 'WebCrypto classical algorithm' },
  { id: 'js-elliptic', kind: 'call-site', ecosystem: 'js', severity: 'quantum', algorithm: 'EC', re: /\bnew\s+(?:EC|elliptic\.ec)\(\s*['"](?:p256|p384|p521|secp256k1|curve25519|ed25519)['"]/, description: 'elliptic EC context' },
  { id: 'js-import-classical', kind: 'import', ecosystem: 'js', severity: 'quantum', algorithm: (m) => (/rsa/.test(g(m)) ? 'RSA' : /tweetnacl/.test(g(m)) ? 'X25519' : 'EC'), re: /(?:from\s+|require\(\s*)['"](node-rsa|elliptic|tweetnacl)['"]/, description: 'single-algorithm classical library import' },
  { id: 'js-pqc', kind: 'pqc-use', ecosystem: 'js', severity: 'pqc', algorithm: (m) => pqcAlg(first(m)), re: /\bgenerateKeyPair(?:Sync)?\(\s*['"`](ml-kem-\d+|ml-dsa-\d+|slh-dsa[\w-]*)['"`]|\b(?:crypto\.)?(encapsulate)\(|['"](@noble\/post-quantum)[\w/.-]*['"]|\b(ml_kem\d+|ml_dsa\d+|slh_dsa\w*)\b|\bname\s*:\s*['"`](ML-KEM-\d+|ML-DSA-\d+)['"`]/, description: 'post-quantum primitive (node:crypto, WebCrypto, noble)' },
  { id: 'js-md5', kind: 'call-site', ecosystem: 'js', severity: 'red', weak: 'broken-hash', context: 'security', algorithm: 'MD5', re: /\bcreateHash\(\s*['"`]md5['"`]|\bCryptoJS\.MD5\(|\bmd5\(/, description: 'MD5 digest' },
  { id: 'js-sha1', kind: 'call-site', ecosystem: 'js', severity: 'red', weak: 'broken-hash', context: 'security', algorithm: 'SHA-1', re: /\bcreate(?:Hash|Hmac)\(\s*['"`]sha1['"`]|\bCryptoJS\.SHA1\(|\bsha1\(/, description: 'SHA-1 digest' },
  { id: 'js-weak-cipher', kind: 'call-site', ecosystem: 'js', severity: 'red', weak: 'broken-cipher', algorithm: (m) => (/rc4/i.test(g(m)) ? 'RC4' : /ede|3des/i.test(g(m)) ? '3DES' : 'DES'), re: /\bcreate(?:Cipher|Decipher)(?:iv)?\(\s*['"`](des[\w-]*|des-ede3[\w-]*|rc4[\w-]*)['"`]|\bCryptoJS\.(DES|TripleDES|RC4)\./, description: 'DES / 3DES / RC4 cipher' },
  { id: 'js-ecb', kind: 'call-site', ecosystem: 'js', severity: 'red', weak: 'ecb-mode', algorithm: 'AES-ECB', re: /['"`]aes-\d{3}-ecb['"`]|\bmode\s*:\s*CryptoJS\.mode\.ECB\b/i, description: 'ECB mode' },
  { id: 'js-static-iv', kind: 'call-site', ecosystem: 'js', severity: 'red', weak: 'static-iv', algorithm: 'IV', re: /\bcreate(?:Cipher|Decipher)iv\(\s*[^,]+,\s*[^,]+,\s*(?:Buffer\.(?:from\(\s*['"`[]|alloc\(\s*\d)|['"`])|\b(?:iv|IV|nonce)\s*(?::\s*[\w<>[\]]+\s*)?=\s*(?:Buffer\.(?:from\(\s*['"`[]|alloc\(\s*\d)|new\s+Uint8Array\(\s*\[|['"`][0-9a-fA-F]{8,}['"`])/, description: 'IV/nonce from a literal or zero buffer' },
  { id: 'js-aes128', kind: 'call-site', ecosystem: 'js', severity: 'yellow', weak: 'cnsa-strength', algorithm: 'AES-128', re: /['"`]aes-?128(?:-[a-z]+)?['"`]|\blength\s*:\s*128\b[^\n]{0,40}AES|AES[^\n]{0,40}\blength\s*:\s*128\b/i, description: 'AES-128' },
  { id: 'js-primitive', kind: 'call-site', ecosystem: 'js', severity: 'info', algorithm: 'primitive', re: /\b(?:createCipheriv|createDecipheriv|createHash|createHmac|createSign|createVerify|generateKeyPair(?:Sync)?|publicEncrypt|privateDecrypt|createECDH|pbkdf2(?:Sync)?|scrypt(?:Sync)?|hkdf(?:Sync)?)\(|\bsubtle\.(?:encrypt|decrypt|sign|verify|generateKey|deriveKey|deriveBits|importKey|digest)\(|\bCryptoJS\.\w+/, description: 'direct crypto primitive call' },

  // ---------------------------------------------------------------- Python
  { id: 'py-keypair', kind: 'call-site', ecosystem: 'py', severity: 'quantum', algorithm: (m) => asymAlg(first(m)), re: /\b(rsa|ec|dsa|dh)\.generate_(?:private_key|parameters)\(|\b(Ed25519|Ed448|X25519|X448)PrivateKey\.generate\(|\b(RSA|ECC|DSA)\.generate\(/, description: 'cryptography / pycryptodome classical key generation' },
  { id: 'py-ecdh', kind: 'call-site', ecosystem: 'py', severity: 'quantum', algorithm: 'ECDH', re: /\bec\.ECDH\(\)/, description: 'cryptography ECDH exchange' },
  { id: 'py-rsa-ops', kind: 'call-site', ecosystem: 'py', severity: 'quantum', algorithm: 'RSA', re: /\bPKCS1_(?:OAEP|v1_5)\.new\(|\bpkcs1_15\.new\(|\bpss\.new\(|\brsa\.newkeys\(|\bpadding\.(?:OAEP|PSS|PKCS1v15)\(/, description: 'RSA encryption / signature' },
  { id: 'py-import-classical', kind: 'import', ecosystem: 'py', severity: 'quantum', algorithm: (m) => (/ecdsa/.test(g(m)) ? 'ECDSA' : 'RSA'), re: /^\s*(?:import|from)\s+(rsa|ecdsa)\b/, description: 'single-algorithm classical library import' },
  { id: 'py-pqc', kind: 'pqc-use', ecosystem: 'py', severity: 'pqc', algorithm: (m) => pqcAlg(first(m)), re: /\b(MLKEM\d+|MLDSA\d+|SLHDSA\w*)|\bfrom\s+cryptography\.hazmat\.primitives\.asymmetric\s+import\s+(?:[\w\s,(]*\b)?(mlkem|mldsa)\b|\boqs\.(KeyEncapsulation|Signature)\(\s*['"]([\w-]+)['"]|^\s*import\s+(oqs)\b/, description: 'post-quantum primitive (pyca, liboqs-python)' },
  { id: 'py-short-rsa', kind: 'call-site', ecosystem: 'py', severity: 'red', weak: 'short-rsa', algorithm: (m) => `RSA-${g(m) || g(m, 2) || g(m, 3)}`, re: new RegExp(`\\bkey_size\\s*=\\s*(${SHORT_RSA_BITS})\\b|\\bRSA\\.generate\\(\\s*(${SHORT_RSA_BITS})\\b|\\brsa\\.newkeys\\(\\s*(${SHORT_RSA_BITS})\\b`), description: 'RSA key below 2048 bits' },
  { id: 'py-md5', kind: 'call-site', ecosystem: 'py', severity: 'red', weak: 'broken-hash', context: 'security', algorithm: 'MD5', re: /\bhashlib\.md5\(|\bhashlib\.new\(\s*['"]md5['"]|\bMD5\.new\(|\bhashes\.MD5\(\)/, description: 'MD5 digest' },
  { id: 'py-sha1', kind: 'call-site', ecosystem: 'py', severity: 'red', weak: 'broken-hash', context: 'security', algorithm: 'SHA-1', re: /\bhashlib\.sha1\(|\bhashlib\.new\(\s*['"]sha1['"]|\bSHA1?\.new\(|\bhashes\.SHA1\(\)|\bhmac\.new\([^)]*\b(?:hashlib\.)?sha1\b/, description: 'SHA-1 digest' },
  { id: 'py-weak-cipher', kind: 'call-site', ecosystem: 'py', severity: 'red', weak: 'broken-cipher', algorithm: (m) => (/3|triple/i.test(g(m)) ? '3DES' : /arc4|rc4/i.test(g(m)) ? 'RC4' : 'DES'), re: /\b(DES3|DES|ARC4)\.new\(|\balgorithms\.(TripleDES|ARC4)\(/, description: 'DES / 3DES / RC4 cipher' },
  { id: 'py-ecb', kind: 'call-site', ecosystem: 'py', severity: 'red', weak: 'ecb-mode', algorithm: 'AES-ECB', re: /\bMODE_ECB\b|\bmodes\.ECB\(/, description: 'ECB mode' },
  { id: 'py-static-iv', kind: 'call-site', ecosystem: 'py', severity: 'red', weak: 'static-iv', algorithm: 'IV', re: /\b(?:iv|IV|nonce)\s*=\s*(?:b['"]|bytes\(\s*(?:\[|\d)|bytearray\(\s*(?:\[|\d)|['"][0-9a-fA-F]{8,}['"])|\bmodes\.(?:CBC|GCM|CTR|CFB|OFB)\(\s*b['"]/, description: 'IV/nonce from a literal' },
  { id: 'py-aes128', kind: 'call-site', ecosystem: 'py', severity: 'yellow', weak: 'cnsa-strength', algorithm: 'AES-128', re: /\bAES(?:GCM|CCM|SIV)?\.generate_key\(\s*(?:bit_length\s*=\s*)?128\b|\balgorithms\.AES128\(/, description: 'AES-128' },
  { id: 'py-sha256-kdf', kind: 'call-site', ecosystem: 'py', severity: 'yellow', weak: 'cnsa-strength', algorithm: 'SHA-256', re: /\b(?:PBKDF2HMAC|HKDF|ConcatKDFHash|X963KDF)\(\s*algorithm\s*=\s*hashes\.SHA256\(\)|\bpbkdf2_hmac\(\s*['"]sha256['"]/, description: 'SHA-256 in a KDF' },
  { id: 'py-primitive', kind: 'call-site', ecosystem: 'py', severity: 'info', algorithm: 'primitive', re: /\bhashlib\.\w+\(|\bhmac\.new\(|\b(?:Cipher|AESGCM|ChaCha20Poly1305|Fernet|PBKDF2HMAC|HKDF)\(|\b(?:AES|DES3?|ChaCha20|PKCS1_OAEP)\.new\(|\b\w+\.generate_private_key\(|\.sign\(\s*[\w.]+,\s*(?:padding|ec)\./, description: 'direct crypto primitive call' },

  // ---------------------------------------------------------------- Go
  { id: 'go-classical', kind: 'call-site', ecosystem: 'go', severity: 'quantum', algorithm: (m) => asymAlg(first(m)), re: /\b(rsa|ecdsa|ed25519|dsa)\.(?:GenerateKey|Sign\w*|Encrypt\w*|Decrypt\w*|GenerateParameters)\(/, description: 'Go classical asymmetric primitive' },
  { id: 'go-ecdh', kind: 'call-site', ecosystem: 'go', severity: 'quantum', algorithm: (m) => (g(m) === 'P256' || g(m) === 'P384' || g(m) === 'P521' ? 'ECDH' : 'X25519'), re: /\becdh\.(P256|P384|P521|X25519)\(\)|\bcurve25519\.(?:X25519|ScalarMult)\(/, description: 'Go ECDH / X25519' },
  { id: 'go-import-classical', kind: 'import', ecosystem: 'go', severity: 'quantum', algorithm: (m) => asymAlg(first(m)), re: /^\s*(?:import\s+)?(?:\w+\s+)?"crypto\/(rsa|ecdsa|ecdh|ed25519|dsa)"/, description: 'Go classical crypto package import' },
  { id: 'go-pqc', kind: 'pqc-use', ecosystem: 'go', severity: 'pqc', algorithm: (m) => pqcAlg(first(m)), re: /\b(mlkem)\.(?:GenerateKey\d+|NewEncapsulationKey\d+|NewDecapsulationKey\d+)\(|"crypto\/(mlkem)"|\btls\.(X25519MLKEM768|SecP256r1MLKEM768|SecP384r1MLKEM1024)\b|"github\.com\/cloudflare\/circl\/(?:kem|sign)\/(mlkem|mldsa|kyber|dilithium)/, description: 'Go post-quantum primitive / hybrid TLS group' },
  { id: 'go-short-rsa', kind: 'call-site', ecosystem: 'go', severity: 'red', weak: 'short-rsa', algorithm: (m) => `RSA-${g(m)}`, re: new RegExp(`\\brsa\\.GenerateKey\\([^,]+,\\s*(${SHORT_RSA_BITS})\\s*\\)`), description: 'RSA key below 2048 bits' },
  { id: 'go-md5', kind: 'call-site', ecosystem: 'go', severity: 'red', weak: 'broken-hash', context: 'security', algorithm: 'MD5', re: /\bmd5\.(?:New|Sum)\(/, description: 'MD5 digest' },
  { id: 'go-sha1', kind: 'call-site', ecosystem: 'go', severity: 'red', weak: 'broken-hash', context: 'security', algorithm: 'SHA-1', re: /\bsha1\.(?:New|Sum)\(/, description: 'SHA-1 digest' },
  { id: 'go-weak-cipher', kind: 'call-site', ecosystem: 'go', severity: 'red', weak: 'broken-cipher', algorithm: (m) => (g(m) === 'NewTripleDESCipher' ? '3DES' : g(m) === 'rc4' ? 'RC4' : 'DES'), re: /\bdes\.(NewCipher|NewTripleDESCipher)\(|\b(rc4)\.NewCipher\(/, description: 'DES / 3DES / RC4 cipher' },
  { id: 'go-static-iv', kind: 'call-site', ecosystem: 'go', severity: 'red', weak: 'static-iv', algorithm: 'IV', re: /\b(?:iv|IV|nonce)\s*:?=\s*\[\]byte(?:\{|\(\s*")/, description: 'IV/nonce from a literal' },
  { id: 'go-primitive', kind: 'call-site', ecosystem: 'go', severity: 'info', algorithm: 'primitive', re: /\b(?:aes\.NewCipher|cipher\.New(?:GCM|CBCEncrypter|CBCDecrypter|CTR)|hmac\.New|sha256\.(?:New|Sum256)|sha512\.(?:New|Sum512)|rsa\.\w+|ecdsa\.\w+|ed25519\.\w+|ecdh\.\w+|mlkem\.\w+|pbkdf2\.Key|hkdf\.New)\(/, description: 'direct crypto primitive call' },

  // ---------------------------------------------------------------- C# / .NET
  { id: 'cs-classical', kind: 'call-site', ecosystem: 'csharp', severity: 'quantum', algorithm: (m) => asymAlg(first(m)), re: /\b(RSA|ECDsa|ECDiffieHellman|DSA)\.Create\(|\bnew\s+(RSA|DSA|ECDsa|ECDiffieHellman)(?:CryptoServiceProvider|Cng|OpenSsl)\(/, description: '.NET classical asymmetric primitive' },
  { id: 'cs-jwt', kind: 'jwt-alg', ecosystem: 'csharp', severity: 'quantum', algorithm: (m) => (/ecdsa/i.test(g(m)) ? 'ECDSA' : 'RSA'), re: /\bSecurityAlgorithms\.(RsaSha\d+|RsaSsaPssSha\d+|EcdsaSha\d+)\b/, description: 'Microsoft.IdentityModel signing algorithm' },
  { id: 'cs-pqc', kind: 'pqc-use', ecosystem: 'csharp', severity: 'pqc', algorithm: (m) => pqcAlg(first(m)), re: /\b(MLKem|MLDsa|SlhDsa|CompositeMLDsa)\.\w+\(|\b(MLKem|MLDsa|SlhDsa)Algorithm\.\w+/, description: '.NET 10 post-quantum primitive' },
  { id: 'cs-short-rsa', kind: 'call-site', ecosystem: 'csharp', severity: 'red', weak: 'short-rsa', algorithm: (m) => `RSA-${g(m) || g(m, 2)}`, re: new RegExp(`\\b(?:RSA\\.Create|new\\s+RSACryptoServiceProvider)\\(\\s*(${SHORT_RSA_BITS})\\s*\\)|\\bKeySize\\s*=\\s*(${SHORT_RSA_BITS})\\b`), description: 'RSA key below 2048 bits' },
  { id: 'cs-md5', kind: 'call-site', ecosystem: 'csharp', severity: 'red', weak: 'broken-hash', context: 'security', algorithm: 'MD5', re: /\bMD5\.(?:Create|HashData)\(|\bnew\s+MD5CryptoServiceProvider\(|\bHashAlgorithmName\.MD5\b/, description: 'MD5 digest' },
  { id: 'cs-sha1', kind: 'call-site', ecosystem: 'csharp', severity: 'red', weak: 'broken-hash', context: 'security', algorithm: 'SHA-1', re: /\bSHA1\.(?:Create|HashData)\(|\bnew\s+SHA1(?:Managed|CryptoServiceProvider)\(|\bHashAlgorithmName\.SHA1\b|\bnew\s+HMACSHA1\(/, description: 'SHA-1 digest' },
  { id: 'cs-weak-cipher', kind: 'call-site', ecosystem: 'csharp', severity: 'red', weak: 'broken-cipher', algorithm: (m) => (/triple/i.test(g(m)) ? '3DES' : /rc2/i.test(g(m)) ? 'RC2' : 'DES'), re: /\b(TripleDES|DES|RC2)\.Create\(|\bnew\s+(TripleDES|DES|RC2)CryptoServiceProvider\(/, description: 'DES / 3DES / RC2 cipher' },
  { id: 'cs-ecb', kind: 'call-site', ecosystem: 'csharp', severity: 'red', weak: 'ecb-mode', algorithm: 'AES-ECB', re: /\bCipherMode\.ECB\b|\.EncryptEcb\(|\.DecryptEcb\(/, description: 'ECB mode' },
  { id: 'cs-static-iv', kind: 'call-site', ecosystem: 'csharp', severity: 'red', weak: 'static-iv', algorithm: 'IV', re: /\.IV\s*=\s*(?:new\s+byte\s*\[\s*\d*\s*\]\s*\{|Encoding\.\w+\.GetBytes\(\s*")|\b(?:iv|IV|nonce)\s*=\s*(?:new\s+byte\s*\[\s*\]\s*\{|Encoding\.\w+\.GetBytes\(\s*")/, description: 'IV/nonce from a literal' },
  { id: 'cs-aes128', kind: 'call-site', ecosystem: 'csharp', severity: 'yellow', weak: 'cnsa-strength', algorithm: 'AES-128', re: /\b(?:aes|Aes|rijndael|Rijndael)\w*\.KeySize\s*=\s*128\b/, description: 'AES-128' },
  { id: 'cs-primitive', kind: 'call-site', ecosystem: 'csharp', severity: 'info', algorithm: 'primitive', re: /\b(?:Aes|AesGcm|RSA|ECDsa|ECDiffieHellman|SHA256|SHA384|SHA512|HMACSHA256|Rijndael|TripleDES|MD5|SHA1|MLKem|MLDsa)\.Create\(|\bnew\s+(?:AesManaged|AesGcm|RijndaelManaged|HMACSHA\d+|SHA\d+Managed|Rfc2898DeriveBytes|RSACryptoServiceProvider)\(/, description: 'direct crypto primitive call' },

  // ---------------------------------------------------------------- Ruby
  { id: 'rb-classical', kind: 'call-site', ecosystem: 'ruby', severity: 'quantum', algorithm: (m) => asymAlg(first(m)), re: /\bOpenSSL::PKey::(RSA|EC|DSA|DH)\.(?:new|generate)\b|\b(Ed25519)::SigningKey\.(?:new|generate)\b|\bRbNaCl::(?:PrivateKey|Signatures::Ed25519)/, description: 'Ruby OpenSSL classical key' },
  { id: 'rb-short-rsa', kind: 'call-site', ecosystem: 'ruby', severity: 'red', weak: 'short-rsa', algorithm: (m) => `RSA-${g(m)}`, re: new RegExp(`\\bOpenSSL::PKey::RSA\\.(?:new|generate)\\(\\s*(${SHORT_RSA_BITS})\\b`), description: 'RSA key below 2048 bits' },
  { id: 'rb-md5', kind: 'call-site', ecosystem: 'ruby', severity: 'red', weak: 'broken-hash', context: 'security', algorithm: 'MD5', re: /\bDigest::MD5\b|\bOpenSSL::Digest::MD5\b|\bOpenSSL::Digest\.new\(\s*['"]MD5['"]/i, description: 'MD5 digest' },
  { id: 'rb-sha1', kind: 'call-site', ecosystem: 'ruby', severity: 'red', weak: 'broken-hash', context: 'security', algorithm: 'SHA-1', re: /\bDigest::SHA1\b|\bOpenSSL::Digest::SHA1\b|\bOpenSSL::Digest\.new\(\s*['"]SHA1['"]/i, description: 'SHA-1 digest' },
  { id: 'rb-weak-cipher', kind: 'call-site', ecosystem: 'ruby', severity: 'red', weak: 'broken-cipher', algorithm: (m) => (/ede3|des3/i.test(g(m)) ? '3DES' : /rc4/i.test(g(m)) ? 'RC4' : 'DES'), re: /\bOpenSSL::Cipher(?:::Cipher)?\.new\(\s*['"](des[\w-]*|rc4[\w-]*)['"]/i, description: 'DES / 3DES / RC4 cipher' },
  { id: 'rb-ecb', kind: 'call-site', ecosystem: 'ruby', severity: 'red', weak: 'ecb-mode', algorithm: 'AES-ECB', re: /\bOpenSSL::Cipher\.new\(\s*['"]aes-\d{3}-ecb['"]/i, description: 'ECB mode' },
  { id: 'rb-static-iv', kind: 'call-site', ecosystem: 'ruby', severity: 'red', weak: 'static-iv', algorithm: 'IV', re: /\.iv\s*=\s*['"]/, description: 'IV from a literal' },
  { id: 'rb-primitive', kind: 'call-site', ecosystem: 'ruby', severity: 'info', algorithm: 'primitive', re: /\bOpenSSL::(?:Cipher|Digest|HMAC|PKey|KDF)\b|\bDigest::(?:SHA\d+|MD5)\b|\bRbNaCl::/, description: 'direct crypto primitive call' },

  // ---------------------------------------------------------------- PHP
  { id: 'php-classical', kind: 'call-site', ecosystem: 'php', severity: 'quantum', algorithm: (m) => (m[1] ? asymAlg(m[1]) : m[2] ? 'X25519' : m[3] ? 'Ed25519' : 'RSA'), re: /\bOPENSSL_KEYTYPE_(RSA|EC|DSA|DH)\b|\bsodium_crypto_(box_keypair|kx_keypair|scalarmult)\(|\bsodium_crypto_(sign_keypair|sign_detached)\(|\bopenssl_(?:public_encrypt|private_decrypt|private_encrypt|public_decrypt)\(|\bRSA::(?:createKey|load|loadPrivateKey)\(/, description: 'PHP classical asymmetric primitive' },
  { id: 'php-short-rsa', kind: 'call-site', ecosystem: 'php', severity: 'red', weak: 'short-rsa', algorithm: (m) => `RSA-${g(m)}`, re: new RegExp(`['"]private_key_bits['"]\\s*=>\\s*(${SHORT_RSA_BITS})\\b`), description: 'RSA key below 2048 bits' },
  { id: 'php-md5', kind: 'call-site', ecosystem: 'php', severity: 'red', weak: 'broken-hash', context: 'security', algorithm: 'MD5', re: /\bmd5\(|\bhash(?:_hmac)?\(\s*['"]md5['"]/, description: 'MD5 digest' },
  { id: 'php-sha1', kind: 'call-site', ecosystem: 'php', severity: 'red', weak: 'broken-hash', context: 'security', algorithm: 'SHA-1', re: /\bsha1\(|\bhash(?:_hmac)?\(\s*['"]sha1['"]/, description: 'SHA-1 digest' },
  { id: 'php-weak-cipher', kind: 'call-site', ecosystem: 'php', severity: 'red', weak: 'broken-cipher', algorithm: (m) => (/ede3|des3/i.test(g(m)) ? '3DES' : /rc4/i.test(g(m)) ? 'RC4' : 'DES'), re: /\bopenssl_(?:encrypt|decrypt)\([^,]+,\s*['"](des[\w-]*|rc4[\w-]*)['"]|\bMCRYPT_(DES|3DES|TRIPLEDES|ARCFOUR)\b/i, description: 'DES / 3DES / RC4 cipher' },
  { id: 'php-ecb', kind: 'call-site', ecosystem: 'php', severity: 'red', weak: 'ecb-mode', algorithm: 'AES-ECB', re: /['"]aes-\d{3}-ecb['"]|\bMCRYPT_MODE_ECB\b/i, description: 'ECB mode' },
  { id: 'php-static-iv', kind: 'call-site', ecosystem: 'php', severity: 'red', weak: 'static-iv', algorithm: 'IV', re: /\bopenssl_(?:encrypt|decrypt)\([^;]*,\s*['"][^'"]{8,}['"]\s*\)|\$iv\s*=\s*['"]/, description: 'IV from a literal' },
  { id: 'php-aes128', kind: 'call-site', ecosystem: 'php', severity: 'yellow', weak: 'cnsa-strength', algorithm: 'AES-128', re: /['"]aes-128-(?:gcm|cbc|ctr|cfb|ofb)['"]/i, description: 'AES-128' },
  { id: 'php-primitive', kind: 'call-site', ecosystem: 'php', severity: 'info', algorithm: 'primitive', re: /\bopenssl_(?:encrypt|decrypt|sign|verify|pkey_new|seal|open|public_encrypt|private_decrypt)\(|\bhash_hmac\(|\bhash_pbkdf2\(|\bsodium_crypto_\w+\(/, description: 'direct crypto primitive call' },

  // ---------------------------------------------------------------- Rust
  { id: 'rs-classical', kind: 'call-site', ecosystem: 'rust', severity: 'quantum', algorithm: (m) => asymAlg(first(m)), re: /\b(Rsa)(?:PrivateKey|PublicKey)::(?:new|from_pkcs\d_\w+)\(|\bsignature::(RSA|ECDSA|ED25519)_\w+|\bagreement::(X25519|ECDH_P256|ECDH_P384)\b|\b(Rsa|Ecdsa|Ed25519)KeyPair::/, description: 'Rust classical asymmetric primitive (rsa / ring)' },
  { id: 'rs-import-classical', kind: 'import', ecosystem: 'rust', severity: 'quantum', algorithm: (m) => ({ rsa: 'RSA', p256: 'ECDSA', p384: 'ECDSA', ed25519_dalek: 'Ed25519', x25519_dalek: 'X25519' } as Record<string, string>)[g(m)] ?? 'EC', re: /^\s*use\s+(rsa|p256|p384|ed25519_dalek|x25519_dalek)::/, description: 'single-algorithm classical crate import' },
  { id: 'rs-pqc', kind: 'pqc-use', ecosystem: 'rust', severity: 'pqc', algorithm: (m) => pqcAlg(first(m)), re: /^\s*use\s+(ml_kem|ml_dsa|slh_dsa|pqcrypto_\w+)::|\b(MlKem\d+|MlDsa\d+)\b|\boqs::(?:kem|sig)::Algorithm::(\w+)/, description: 'Rust post-quantum crate' },
  { id: 'rs-short-rsa', kind: 'call-site', ecosystem: 'rust', severity: 'red', weak: 'short-rsa', algorithm: (m) => `RSA-${g(m)}`, re: new RegExp(`\\bRsaPrivateKey::new\\([^,]+,\\s*(${SHORT_RSA_BITS})\\s*\\)`), description: 'RSA key below 2048 bits' },
  { id: 'rs-md5', kind: 'call-site', ecosystem: 'rust', severity: 'red', weak: 'broken-hash', context: 'security', algorithm: 'MD5', re: /\bmd5::compute\(|\bMd5::(?:new|digest)\(/, description: 'MD5 digest' },
  { id: 'rs-sha1', kind: 'call-site', ecosystem: 'rust', severity: 'red', weak: 'broken-hash', context: 'security', algorithm: 'SHA-1', re: /\bSha1::(?:new|digest)\(|\bdigest::SHA1_FOR_LEGACY_USE_ONLY\b/, description: 'SHA-1 digest' },
  { id: 'rs-weak-cipher', kind: 'call-site', ecosystem: 'rust', severity: 'red', weak: 'broken-cipher', algorithm: (m) => (/Tdes/.test(g(m)) ? '3DES' : /Rc4/.test(g(m)) ? 'RC4' : 'DES'), re: /\b(Des|TdesEde3|Rc4)::new/, description: 'DES / 3DES / RC4 cipher' },
  { id: 'rs-ecb', kind: 'call-site', ecosystem: 'rust', severity: 'red', weak: 'ecb-mode', algorithm: 'AES-ECB', re: /\becb::(?:Encryptor|Decryptor)\b/, description: 'ECB mode' },
  { id: 'rs-aes128', kind: 'call-site', ecosystem: 'rust', severity: 'yellow', weak: 'cnsa-strength', algorithm: 'AES-128', re: /\bAes128(?:Gcm)?::new|\baead::AES_128_GCM\b/, description: 'AES-128' },
  { id: 'rs-primitive', kind: 'call-site', ecosystem: 'rust', severity: 'info', algorithm: 'primitive', re: /\b(?:Aes\d+Gcm|ChaCha20Poly1305|Sha\d+|Hmac::<\w+>|RsaPrivateKey|SigningKey|EncodingKey)::\w+|\bring::(?:aead|digest|hmac|signature|agreement|pbkdf2)::/, description: 'direct crypto primitive call' },

  // ---------------------------------------------------------------- JWT algorithm (any text file)
  { id: 'jwt-asym-alg', kind: 'jwt-alg', ecosystem: 'any', severity: 'quantum', algorithm: (m) => (first(m) === 'ES' ? 'ECDSA' : /^eddsa$/i.test(first(m)) ? 'Ed25519' : 'RSA'), re: /\b(?:alg|algs|algorithm|algorithms|jwt[_-]?alg\w*|signing[_-]?alg\w*|JWT_ALGORITHM|JWT_ALG)\b['"]?\s*[:=]+\s*\[?\s*['"]?(?:(RS|PS|ES)(?:256|384|512)|(EdDSA))\b/i, description: 'JWT asymmetric algorithm (RS*/PS*/ES*/EdDSA)' },
  { id: 'jwt-sha256', kind: 'jwt-alg', ecosystem: 'any', severity: 'yellow', weak: 'cnsa-strength', algorithm: 'SHA-256', re: /\b(?:alg|algs|algorithm|algorithms|jwt[_-]?alg\w*|signing[_-]?alg\w*|JWT_ALGORITHM|JWT_ALG)\b['"]?\s*[:=]+\s*\[?\s*['"]?(?:RS|PS|ES)256\b/i, description: 'JWT signature with SHA-256 (CNSA 2.0 non-compliant; HS256 is a MAC and out of scope)' },

  // ---------------------------------------------------------------- TLS configuration
  { id: 'tls-groups', kind: 'tls-config', ecosystem: 'tls-config', severity: 'quantum', algorithm: 'groups', re: /^\s*(?:ssl_ecdh_curve|ssl_conf_command\s+(?:Groups|Curves)|SSLOpenSSLConfCmd\s+(?:Groups|Curves)|Groups|Curves|ecdh[_-]curves?|curves|groups|ecdh_curve|ssl-default-bind-curves|ssl-default-server-curves)\b\s*[:=]?\s*(.+)$/i, description: 'TLS key-exchange group list' },
  { id: 'tls-ciphers-kex', kind: 'tls-config', ecosystem: 'tls-config', severity: 'quantum', algorithm: 'ciphers', re: /^\s*(?:ssl_ciphers|SSLCipherSuite|CipherString|ciphers|ssl-default-bind-ciphers|ssl-default-server-ciphers|cipher_suites)\b\s*[:=]?\s*(.+)$/i, description: 'TLS cipher list (classical key exchange)' },
  { id: 'tls-weak-cipher', kind: 'tls-config', ecosystem: 'tls-config', severity: 'red', weak: 'broken-cipher', algorithm: (m) => (/rc4/i.test(g(m)) ? 'RC4' : /3des|des-cbc3/i.test(g(m)) ? '3DES' : /md5/i.test(g(m)) ? 'MD5' : 'DES'), re: /^\s*(?:ssl_ciphers|SSLCipherSuite|CipherString|ciphers|ssl-default-bind-ciphers|ssl-default-server-ciphers|cipher_suites)\b[^#\n]*?(?<![!-])\b((?:[\w-]*-)?(?:RC4|3DES|DES-CBC3|DES-CBC|EXP|MD5)(?:-[\w-]*)?)\b/i, description: 'TLS cipher list enabling RC4 / 3DES / DES / MD5' },
  { id: 'tls-pqc', kind: 'pqc-use', ecosystem: 'tls-config', severity: 'pqc', algorithm: (m) => pqcAlg(first(m)), re: new RegExp(HYBRID_GROUP.source, 'i'), description: 'hybrid / PQC TLS group' },

  // ---------------------------------------------------------------- SSH configuration
  { id: 'ssh-algorithms', kind: 'ssh-config', ecosystem: 'ssh-config', severity: 'quantum', algorithm: 'ssh', re: /^\s*(KexAlgorithms|HostKeyAlgorithms|PubkeyAcceptedAlgorithms|PubkeyAcceptedKeyTypes|CASignatureAlgorithms|HostKey)\b\s*=?\s*(.+)$/i, description: 'SSH key-exchange / host-key algorithm list' },
  { id: 'ssh-weak', kind: 'ssh-config', ecosystem: 'ssh-config', severity: 'red', weak: 'broken-cipher', algorithm: (m) => (/hmac-md5/i.test(g(m)) ? 'MD5' : /arcfour/i.test(g(m)) ? 'RC4' : /3des/i.test(g(m)) ? '3DES' : /dss/i.test(g(m)) ? 'DSA' : 'SHA-1'), re: /^\s*(?:Ciphers|MACs|KexAlgorithms|HostKeyAlgorithms)\b[^#\n]*?\b(3des-cbc|arcfour\w*|hmac-md5[\w@.-]*|diffie-hellman-group1-sha1|diffie-hellman-group-exchange-sha1|ssh-dss)\b/i, description: 'SSH config enabling 3DES / RC4 / MD5 / SHA-1 KEX / DSA' },
  { id: 'ssh-pqc', kind: 'pqc-use', ecosystem: 'ssh-config', severity: 'pqc', algorithm: (m) => pqcAlg(first(m)), re: /\b(mlkem768x25519-sha256|sntrup761x25519-sha512(?:@openssh\.com)?)\b/i, description: 'hybrid PQC SSH key exchange' },

  // ---------------------------------------------------------------- IaC key specs
  { id: 'iac-key-spec', kind: 'iac-key-spec', ecosystem: 'iac', severity: 'quantum', algorithm: (m) => (/^(EC|ECC|ECDSA)/i.test(g(m)) ? 'ECDSA' : /^ED25519/i.test(g(m)) ? 'Ed25519' : 'RSA'), re: /\b(?:customer_master_key_spec|key_spec|KeySpec|CustomerMasterKeySpec|key_algorithm|key_type|kty|algorithm|Algorithm)\b['"]?\s*[:=]\s*['"]?((?:RSA|EC|ECC|ECDSA|ED25519)(?:[_-][A-Z0-9_-]+)?)\b/i, description: 'KMS / Key Vault / tls_private_key classical key spec' },
  { id: 'iac-pqc', kind: 'pqc-use', ecosystem: 'iac', severity: 'pqc', algorithm: (m) => pqcAlg(first(m)), re: /\b(?:customer_master_key_spec|key_spec|KeySpec|algorithm)\b['"]?\s*[:=]\s*['"]?(ML_DSA_\d+|ML-DSA-\d+|PQ_SIGN_\w+)\b/i, description: 'post-quantum KMS key spec' },
  { id: 'iac-short-rsa', kind: 'iac-key-spec', ecosystem: 'iac', severity: 'red', weak: 'short-rsa', algorithm: (m) => `RSA-${g(m) || g(m, 2)}`, re: new RegExp(`\\bRSA_(${SHORT_RSA_BITS})\\b|\\b(?:rsa_bits|key_size|KeySize)\\b\\s*[:=]\\s*['"]?(${SHORT_RSA_BITS})\\b`, 'i'), description: 'IaC RSA key below 2048 bits' },
  { id: 'iac-aes128', kind: 'iac-key-spec', ecosystem: 'iac', severity: 'yellow', weak: 'cnsa-strength', algorithm: 'AES-128', re: /\b(?:key_spec|KeySpec|data_key_spec)\b['"]?\s*[:=]\s*['"]?AES_128\b/i, description: 'KMS AES-128 data key spec' },
  { id: 'iac-p256', kind: 'iac-key-spec', ecosystem: 'iac', severity: 'yellow', weak: 'cnsa-strength', algorithm: 'P-256', re: /\b(?:ECC_NIST_P256|EC_SIGN_P256_SHA256|P-256|ecdsa_curve\s*=\s*"P256")\b/, description: 'P-256 key spec' },

  // ---------------------------------------------------------------- P-256 (Yellow) across source
  { id: 'p256', kind: 'call-site', ecosystem: 'any', severity: 'yellow', weak: 'cnsa-strength', algorithm: 'P-256', re: /\b(?:secp256r1|prime256v1|SECP256R1|elliptic\.P256\(\)|ecdh\.P256\(\)|ECCurve\.NamedCurves\.nistP256|ec\.SECP256R1\(\)|ECC_NIST_P256|['"]P-256['"]|['"]p256['"])/, description: 'NIST P-256 curve (CNSA 2.0 requires P-384+ / ML-KEM)' },
];

/** Security identifiers for the MD5/SHA-1 context window (D6). */
export const SECURITY_CONTEXT = /pass(?:word|wd)?|\bpwd\b|secret|signature|\bsign(?:ed|er|ing)?\b|hmac|token|auth|credential|\bkdf\b|pbkdf|derive|\bsalt\b|login|nonce|session|api[_-]?key|private/i;
/** Documented suppressions (D6): never silent — counted in `suppressed`. */
export const NON_SECURITY_CONTEXT = /usedforsecurity\s*=\s*False|etag|e_tag|cache[_-]?key|cachekey|checksum|check_sum|fingerprint|content[_-]?hash|content[_-]?md5|integrity|dedup|hash-object|\bblob\s+\$?\{?\w*\}?\\0|git\s+object|file[_-]?hash|md5sum|sha1sum|etag/i;
/** RSA must appear near a bare `.initialize(1024)` for the Java short-RSA rule. */
export const RSA_NEAR = /\bRSA\b/;

/** Ecosystems with SEC-12 rules (others are reported uncovered). */
export const SEC12_COVERED: ReadonlySet<string> = new Set(['java', 'js', 'py', 'go', 'csharp', 'ruby', 'php', 'rust']);

/** File-extension → family. Languages listed under `uncovered` are detected but have no rules. */
export function familyOf(path: string): { family: FileFamily | null; language: string | null } {
  const p = path.toLowerCase();
  const base = p.split('/').pop() ?? p;
  if (/(^|[._-])sshd?_config(\.d)?$|^sshd?_config|\/ssh\/[^/]*config/.test(base) || /(^|\/)(sshd_config|ssh_config)(\.d\/[^/]+)?$/.test(p)) return { family: 'ssh-config', language: null };
  if (/\.(conf|cnf|cfg)$/.test(base) || /^(nginx|httpd|apache2?|haproxy|openssl|stunnel|envoy|caddy)[^/]*$/.test(base) || base === '.htaccess' || /(^|\/)(nginx|apache2?|httpd|haproxy|sites-(?:available|enabled)|conf\.d)\//.test(p)) return { family: 'tls-config', language: null };
  if (/\.(tf|tfvars|hcl|bicep)$/.test(base) || /(cloudformation|template)\.(ya?ml|json)$/.test(base) || /(^|\/)(terraform|cloudformation|cdk|pulumi|infra|iac|k8s|kubernetes|helm|charts)\//.test(p) && /\.(ya?ml|json)$/.test(base)) return { family: 'iac', language: null };
  const ext = base.includes('.') ? base.slice(base.lastIndexOf('.') + 1) : '';
  const map: Record<string, CryptoEcosystem> = {
    java: 'java', kt: 'java', kts: 'java', scala: 'java', groovy: 'java',
    js: 'js', mjs: 'js', cjs: 'js', jsx: 'js', ts: 'js', tsx: 'js', mts: 'js', cts: 'js',
    py: 'py', pyw: 'py',
    go: 'go',
    cs: 'csharp', vb: 'csharp', fs: 'csharp',
    rb: 'ruby', rake: 'ruby',
    php: 'php', phtml: 'php',
    rs: 'rust',
  };
  if (map[ext]) {
    if (/\.min\.js$|\.d\.ts$/.test(base)) return { family: null, language: null };
    return { family: map[ext], language: map[ext] };
  }
  const uncovered: Record<string, string> = {
    c: 'c', h: 'c', cc: 'cpp', cpp: 'cpp', cxx: 'cpp', hpp: 'cpp', hh: 'cpp', swift: 'swift', m: 'objc', mm: 'objc',
    pl: 'perl', pm: 'perl', dart: 'dart', ex: 'elixir', exs: 'elixir', erl: 'erlang', lua: 'lua', cbl: 'cobol', cob: 'cobol',
    bas: 'vb6', cls: 'vb6', frm: 'vb6', pas: 'delphi', dpr: 'delphi', hs: 'haskell', clj: 'clojure', r: 'r', jl: 'julia',
  };
  if (uncovered[ext]) return { family: null, language: uncovered[ext] };
  if (/\.(ya?ml|json|toml|ini|properties|env|xml|config)$/.test(base) || base === '.env') return { family: 'config', language: null };
  return { family: null, language: null };
}

/** Comment-only line for the families the walker knows (D: skip comment-only lines). */
export function isCommentLine(line: string, family: FileFamily): boolean {
  const t = line.trimStart();
  if (!t) return true;
  if (family === 'py' || family === 'ruby' || family === 'tls-config' || family === 'ssh-config' || family === 'config') return t.startsWith('#') || t.startsWith(';');
  if (family === 'iac') return t.startsWith('#') || t.startsWith('//') || t.startsWith('/*') || t.startsWith('*');
  if (family === 'php') return t.startsWith('//') || t.startsWith('#') || t.startsWith('/*') || t.startsWith('*');
  if (family === 'csharp') return t.startsWith('//') || t.startsWith('/*') || t.startsWith('*') || t.startsWith("'");
  return t.startsWith('//') || t.startsWith('/*') || t.startsWith('*');
}

/** Rules applicable to a file family (stable order). */
export function rulesFor(family: FileFamily): CryptoRule[] {
  return CRYPTO_RULES.filter((r) => {
    if (r.ecosystem === family) return true;
    if (r.ecosystem !== 'any') return false;
    // JWT and P-256 rules run on source and generic configuration, not on TLS/SSH lists.
    return family !== 'tls-config' && family !== 'ssh-config';
  });
}

/** Classical algorithm tokens in a TLS group list. */
export function tlsGroupAlgorithms(list: string): string[] {
  const out = new Set<string>();
  for (const tok of list.split(/[\s:,;'"]+/).filter(Boolean)) {
    const t = tok.toLowerCase();
    if (HYBRID_GROUP.test(tok)) continue;
    if (/^(x25519|x448)$/.test(t)) out.add(t === 'x25519' ? 'X25519' : 'X448');
    else if (/^(prime256v1|secp256r1|p-?256|secp384r1|p-?384|secp521r1|p-?521|auto)$/.test(t)) out.add('ECDH');
    else if (/^ffdhe\d+$/.test(t)) out.add('DH');
  }
  return [...out].sort();
}

/** Classical key-exchange families in a TLS cipher string (`!`/`-` exclusions ignored). */
export function tlsCipherKex(list: string): string[] {
  const out = new Set<string>();
  for (const tok of list.split(/[\s:,;'"]+/).filter(Boolean)) {
    if (/^[!-]/.test(tok)) continue;
    if (/ECDHE|EECDH|kECDHE/i.test(tok)) out.add('ECDH');
    else if (/\bDHE|EDH|kDHE/i.test(tok)) out.add('DH');
    else if (/^(?:AES\d*-|DES-CBC3-|RC4-)|kRSA|^RSA$|TLS_RSA_/i.test(tok)) out.add('RSA');
  }
  return [...out].sort();
}

/** Classical algorithms in an SSH algorithm list. */
export function sshAlgorithms(list: string): string[] {
  const out = new Set<string>();
  for (const tok of list.split(/[\s,]+/).filter(Boolean)) {
    const t = tok.toLowerCase();
    if (/mlkem|sntrup/.test(t)) continue;
    if (/^curve25519-sha256/.test(t)) out.add('X25519');
    else if (/^ecdh-sha2-/.test(t)) out.add('ECDH');
    else if (/^diffie-hellman-/.test(t)) out.add('DH');
    else if (/^ecdsa-sha2-|sk-ecdsa/.test(t)) out.add('ECDSA');
    else if (/ssh-ed25519|sk-ssh-ed25519/.test(t)) out.add('Ed25519');
    else if (/ssh-rsa|rsa-sha2-|_rsa_key$/.test(t)) out.add('RSA');
    else if (/ssh-dss|_dsa_key$/.test(t)) out.add('DSA');
    else if (/_ecdsa_key$/.test(t)) out.add('ECDSA');
    else if (/_ed25519_key$/.test(t)) out.add('Ed25519');
  }
  return [...out].sort();
}

/** A name that denotes an algorithm choice (`JWT_ALGORITHM`, `signingAlgorithm`, `crypto.kem`), not a substring hit (`ALGOLIA_KEY`). */
const ALG_TOKEN = String.raw`(?:(?<![A-Za-z])(?:ALG(?:ORITHMS?)?|ALGO|CIPHERS?|KEM|alg(?:orithms?)?|algo|ciphers?|kem)(?![A-Za-z])|(?<=[a-z0-9])(?:Alg(?:orithms?)?|Algo|Ciphers?|Kem)(?![a-z]))`;
/** A configuration or environment source. */
const CONFIG_ROOT = String.raw`(?:(?:current_app|app|this)\.config|config(?:uration)?|Configuration(?:Manager)?|[Ss]ettings|cfg|conf|Config|env|ENV|os\.environ|os|process\.env|System|Environment|viper|props|properties|options|opts|Rails\.application\.config)`;
const CONFIG_READER = String.raw`(?:get\w*|getenv|fetch|require|Get\w*)`;
const KEY_STRING = String.raw`['"][^'"\n]*?${ALG_TOKEN}[^'"\n]*['"]`;

/**
 * Config-selected algorithm signals (SEC-13; improve-crypto-rule-accuracy D5): the *algorithm identifier* is
 * read from configuration or the environment. Two shapes count:
 *  (a) a config/env access whose key or attribute names the algorithm — `config.get('JWT_ALGORITHM')`,
 *      `os.environ["JWT_ALG"]`, `settings.SIGNING_ALGORITHM`, `@Value("${jwt.algorithm}")`, `viper.GetString("crypto.kem")`;
 *  (b) an algorithm-named assignment or keyword argument whose value is a config/env access — `algorithm=settings.JWT_ALG`.
 * A literal algorithm on a line that reads an unrelated key (`algorithms=["HS256"]` beside `config.get('SECRET_KEY')`) does not match.
 */
export const CONFIG_SELECTED = new RegExp([
  // (a) reader call with an algorithm-naming key string
  String.raw`\b${CONFIG_ROOT}(?:\.\w+)*\.${CONFIG_READER}\s*\(\s*${KEY_STRING}`,
  String.raw`\b(?:getenv|env)\s*\(\s*${KEY_STRING}`,
  // (a) subscript access
  String.raw`\b${CONFIG_ROOT}(?:\.\w+)*\[\s*${KEY_STRING}\s*\]`,
  // (a) attribute access
  String.raw`(?<![\w.])(?:(?:current_app|app|this)\.config|[Ss]ettings|config|Config|cfg|conf|process\.env|env|ENV|props|options|opts)\.(?:\w+\.)*\w*?${ALG_TOKEN}\w*`,
  // (a) Spring placeholder
  String.raw`@Value\(\s*["']\$\{[^}"']*?${ALG_TOKEN}[^}"']*\}`,
  // (b) algorithm-named target assigned from a config/env access
  String.raw`(?<![\w.])\w*?${ALG_TOKEN}\w*\s*(?<![=!<>])[:=](?!=)\s*(?:await\s+)?${CONFIG_ROOT}(?:\.\w+|\[|\()`,
].join('|'));

/** CycloneDX CBOM markers (SEC-13 presence check). */
export const CBOM_FILE = /(^|\/)(cbom|bom|[^/]+\.cdx|[^/]+\.cbom|cyclonedx[^/]*)\.json$/i;
export const CBOM_CONTENT = /"bomFormat"\s*:\s*"CycloneDX"[\s\S]{0,200000}"cryptographic-asset"|"cryptographic-asset"[\s\S]{0,200000}"bomFormat"\s*:\s*"CycloneDX"/;

/** Inventory-only rules (add-cbom-export D5): strong primitives the pack does not grade. A match is an `info`
 * finding of kind `inventory` that feeds only the uncapped `sec12.inventory` aggregate and the CBOM — it never
 * enters a SEC-11/12/13 count, grade, status, suppression or evidence ordering. Applied to source files only. */
export type InventoryRule = { id: string; algorithm: string; primitive: 'block-cipher' | 'ae' | 'hash' | 'mac' | 'kdf'; key_bits?: number; re: RegExp };
export const INVENTORY_RULES: InventoryRule[] = [
  { id: 'inv-aes-256', algorithm: 'AES-256', primitive: 'block-cipher', key_bits: 256, re: /\bAES[-_ ]?256\b|\baes-?256-(?:gcm|cbc|ctr|ccm)\b|\bAes256\w*/i },
  { id: 'inv-aes-192', algorithm: 'AES-192', primitive: 'block-cipher', key_bits: 192, re: /\bAES[-_ ]?192\b|\baes-?192-(?:gcm|cbc|ctr|ccm)\b|\bAes192\w*/i },
  { id: 'inv-chacha20-poly1305', algorithm: 'ChaCha20-Poly1305', primitive: 'ae', re: /chacha20[-_]?poly1305/i },
  { id: 'inv-sha-384', algorithm: 'SHA-384', primitive: 'hash', re: /\bSHA[-_]?384\b/i },
  { id: 'inv-sha-512', algorithm: 'SHA-512', primitive: 'hash', re: /\bSHA[-_]?512\b/i },
  { id: 'inv-sha3', algorithm: 'SHA-3', primitive: 'hash', re: /\bSHA[-_]?3(?:[-_]?(?:224|256|384|512))?\b/i },
  { id: 'inv-hmac', algorithm: 'HMAC', primitive: 'mac', re: /\b(?:createHmac|hash_hmac)\b|\bhmac\.(?:new|New)\(|\bHmac[A-Z]\w*|\bHMAC(?:SHA\d+)?\b/ },
  { id: 'inv-hkdf', algorithm: 'HKDF', primitive: 'kdf', re: /\bhkdf\w*/i },
  { id: 'inv-pbkdf2', algorithm: 'PBKDF2', primitive: 'kdf', re: /\bpbkdf2\w*/i },
  { id: 'inv-argon2', algorithm: 'Argon2', primitive: 'kdf', re: /(?<![A-Za-z0-9])argon2(?:id|i|d)?(?![A-Za-z0-9])/i },
  { id: 'inv-scrypt', algorithm: 'scrypt', primitive: 'kdf', re: /(?<![A-Za-z0-9])scrypt(?:Sync)?(?![A-Za-z0-9])/i },
  { id: 'inv-bcrypt', algorithm: 'bcrypt', primitive: 'kdf', re: /(?<![A-Za-z0-9])bcrypt(?![A-Za-z0-9])/i },
];
export const INVENTORY_PRIMITIVE: Record<string, InventoryRule['primitive']> = Object.fromEntries(INVENTORY_RULES.map((r) => [r.algorithm, r.primitive]));

/** Whether a committed CBOM was produced by `leapscore-scan` itself (add-cbom-export D7): its tool metadata names
 * the producer. A third-party CBOM, or unparseable JSON that does not name it, is not excluded. */
export function isLeapscoreCbom(text: string): boolean {
  try {
    const tools = (JSON.parse(text) as { metadata?: { tools?: unknown } }).metadata?.tools as
      | Array<{ name?: string }> | { components?: Array<{ name?: string }>; services?: Array<{ name?: string }> } | undefined;
    const list = Array.isArray(tools) ? tools : [...(tools?.components ?? []), ...(tools?.services ?? [])];
    return list.some((t) => t?.name === 'leapscore-scan');
  } catch {
    return /"name"\s*:\s*"leapscore-scan"/.test(text.slice(0, 16384));
  }
}
