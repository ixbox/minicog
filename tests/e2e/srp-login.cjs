/*
 * 起動中の MiniCog に、amazon-cognito-identity-js（Cognito の公式 SDK）から USER_SRP_AUTH でサインインする。
 *
 *   mkdir /tmp/srp-e2e && cd /tmp/srp-e2e && npm init -y && npm install amazon-cognito-identity-js@6
 *   MINICOG_ENDPOINT=http://127.0.0.1:9229 MINICOG_USER_POOL_ID=ap-northeast-1_minicog \
 *   MINICOG_CLIENT_ID=web MINICOG_USERNAME=alice MINICOG_PASSWORD=password123 \
 *     node /path/to/minicog/tests/e2e/srp-login.cjs
 *
 * amazon-cognito-identity-js はカレントディレクトリの node_modules から読み込む。
 * 成功するとアクセストークンの username を出力し、失敗すると終了コード 1 で終わる。
 */

const { AuthenticationDetails, CognitoUser, CognitoUserPool } = require(
  require.resolve('amazon-cognito-identity-js', { paths: [process.cwd()] }),
);

const env = (name, fallback) => {
  const value = process.env[name] ?? fallback;
  if (value === undefined) {
    console.error(`${name} is required`);
    process.exit(2);
  }
  return value;
};

const pool = new CognitoUserPool({
  UserPoolId: env('MINICOG_USER_POOL_ID', 'ap-northeast-1_minicog'),
  ClientId: env('MINICOG_CLIENT_ID', 'web'),
  endpoint: env('MINICOG_ENDPOINT', 'http://127.0.0.1:9229'),
});
const user = new CognitoUser({ Username: env('MINICOG_USERNAME'), Pool: pool });
const details = new AuthenticationDetails({ Username: env('MINICOG_USERNAME'), Password: env('MINICOG_PASSWORD') });

user.authenticateUser(details, {
  onSuccess(session) {
    const payload = session.getAccessToken().decodePayload();
    if (payload.token_use !== 'access') {
      console.error('unexpected token_use', payload);
      process.exit(1);
    }
    console.log(payload.username);
  },
  onFailure(err) {
    console.error(err.code ?? err.name, err.message);
    process.exit(1);
  },
  newPasswordRequired() {
    console.error('NEW_PASSWORD_REQUIRED');
    process.exit(1);
  },
});
