/*
 * tests/fixtures/srp.json（SRP のテストベクタ）を、amazon-cognito-identity-js の実装で作る。
 *
 * MiniCog の SrpServer が Cognito の公式 SDK と同じ計算をしているかを確かめるためのもの。
 * SDK のクライアント側の計算（A、署名）と、SDK の部品（padHex、hash、hexHash）で組み立てた verifier を出力する。
 *
 *   mkdir /tmp/srpgen && cd /tmp/srpgen && npm init -y && npm install amazon-cognito-identity-js@6
 *   node /path/to/minicog/tests/fixtures/generate-srp-fixture.cjs > /path/to/minicog/tests/fixtures/srp.json
 *
 * amazon-cognito-identity-js はカレントディレクトリの node_modules から読み込む。
 */

const crypto = require('node:crypto');

const load = (name) => require(require.resolve(name, { paths: [process.cwd()] }));
const AuthenticationHelper = load('amazon-cognito-identity-js/lib/AuthenticationHelper').default;
const BigInteger = load('amazon-cognito-identity-js/lib/BigInteger').default;

const modPow = (base, exponent, modulus) =>
  new Promise((resolve, reject) => base.modPow(exponent, modulus, (err, value) => (err ? reject(err) : resolve(value))));

const cases = [
  {
    userPoolId: 'ap-northeast-1_test',
    username: 'alice',
    password: 'password123',
    salt: '0a1b2c3d4e5f60718293a4b5c6d7e8f9',
    a: 'c0ffee'.repeat(21) + '42',
    b: '1234567890abcdef'.repeat(4),
    secretBlock: Buffer.from('minicog-secret-block-0001').toString('base64'),
    timestamp: 'Tue Jan 5 08:03:09 UTC 2021',
  },
  {
    userPoolId: 'us-east-1_AbCdEf123',
    username: '6f1c2d3e-4b5a-4c6d-8e7f-90a1b2c3d4e5',
    password: 'パスワード!Ab1',
    salt: 'f3e2d1c0b9a8978685746352413020ff',
    a: '7'.repeat(256),
    b: 'fedcba9876543210'.repeat(4),
    secretBlock: crypto.createHash('sha256').update('block-2').digest('base64'),
    timestamp: 'Sun Dec 31 23:59:59 UTC 2034',
  },
];

(async () => {
  const out = [];
  for (const c of cases) {
    const poolName = c.userPoolId.split('_')[1];
    const helper = new AuthenticationHelper(poolName);

    // サーバー側: verifier と B（SDK の padHex / hash / hexHash で組み立てる）
    const salt = new BigInteger(c.salt, 16);
    const x = new BigInteger(helper.hexHash(helper.padHex(salt) + helper.hash(`${poolName}${c.username}:${c.password}`)), 16);
    const v = await modPow(helper.g, x, helper.N);
    const gb = await modPow(helper.g, new BigInteger(c.b, 16), helper.N);
    const B = helper.k.multiply(v).add(gb).mod(helper.N);

    // クライアント側: SDK の計算そのもの（a を固定する）
    helper.smallAValue = new BigInteger(c.a, 16);
    helper.largeAValue = undefined;
    const A = await new Promise((resolve, reject) => helper.getLargeAValue((err, value) => (err ? reject(err) : resolve(value))));
    const key = await new Promise((resolve, reject) =>
      helper.getPasswordAuthenticationKey(c.username, c.password, B, salt, (err, value) => (err ? reject(err) : resolve(value))));
    const message = Buffer.concat([
      Buffer.from(poolName, 'utf8'),
      Buffer.from(c.username, 'utf8'),
      Buffer.from(c.secretBlock, 'base64'),
      Buffer.from(c.timestamp, 'utf8'),
    ]);
    const signature = crypto.createHmac('sha256', key).update(message).digest('base64');

    out.push({
      ...c,
      verifier: v.toString(16),
      A: A.toString(16),
      B: B.toString(16),
      signature,
    });
  }
  process.stdout.write(JSON.stringify(out, null, 2) + '\n');
})().catch((err) => {
  console.error(err);
  process.exit(1);
});
