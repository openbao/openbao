/**
 * Copyright (c) 2026 OpenBao a Series of LF Projects, LLC
 * SPDX-License-Identifier: MPL-2.0
 */

import { create } from 'ember-cli-page-object';
import { module, test } from 'qunit';
import { setupApplicationTest } from 'ember-qunit';
import { v4 as uuidv4 } from 'uuid';
import { click, currentURL, fillIn, settled, visit, waitFor } from '@ember/test-helpers';

import authPage from 'vault/tests/pages/auth';
import logout from 'vault/tests/pages/logout';
import authForm from 'vault/tests/pages/components/auth-form';
import enablePage from 'vault/tests/pages/settings/auth/enable';
import consoleClass from 'vault/tests/pages/components/console/ui-panel';

const consoleComponent = create(consoleClass);
const authFormComponent = create(authForm);

const OIDC_USER = 'device-user';
const USER_PASSWORD = 'mypassword';
const CLIENT_NAME = 'my-cli';
const PROVIDER_NAME = 'device-provider';
const DEVICE_GRANT_TYPE = 'urn:ietf:params:oauth:grant-type:device_code';

const SELECTORS = {
  title: '[data-test-device-title]',
  form: '[data-test-device-form]',
  userCodeInput: '[data-test-device-user-code-input]',
  continue: '[data-test-device-continue]',
  confirm: '[data-test-device-confirm]',
  clientName: '[data-test-device-client-name]',
  scopes: '[data-test-device-scopes]',
  userCode: '[data-test-device-user-code]',
  approve: '[data-test-device-approve]',
  deny: '[data-test-device-deny]',
  approved: '[data-test-device-approved]',
  denied: '[data-test-device-denied]',
  error: '[data-test-device-error]',
};

const runCommands = async function (commands) {
  await consoleComponent.runCommands(commands);
  const output = consoleComponent.lastLogOutput;
  if (output.includes('error occurred')) {
    throw new Error(`OIDC setup failed: ${output}`);
  }
  return output;
};

// Sets up a userpass user that is allowed to use a public client with the
// device authorization grant enabled. Must be run while logged in as root.
const setupDeviceFlow = async function (uid) {
  const authMethodPath = `oidc-device-userpass-${uid}`;
  await enablePage.enable('userpass', authMethodPath);
  await runCommands([`write auth/${authMethodPath}/users/${OIDC_USER} password="${USER_PASSWORD}"`]);
  const accessor = await runCommands([`read -field=accessor sys/internal/ui/mounts/auth/${authMethodPath}`]);
  const entityId = await runCommands([
    `write identity/entity name="${OIDC_USER}"`,
    `read -field=id identity/entity/name/${OIDC_USER}`,
  ]);
  await runCommands([
    `write identity/entity-alias name="${OIDC_USER}" canonical_id="${entityId}" mount_accessor="${accessor}"`,
    `write identity/oidc/assignment/device-assignment entity_ids="${entityId}"`,
    `write identity/oidc/client/${CLIENT_NAME} assignments="device-assignment" client_type="public" device_code=true`,
  ]);
  const clientId = await runCommands([`read -field=client_id identity/oidc/client/${CLIENT_NAME}`]);
  await runCommands([`write identity/oidc/provider/${PROVIDER_NAME} allowed_client_ids="${clientId}"`]);
  return { authMethodPath, clientId };
};

// Sends an unauthenticated, form-encoded request as an OAuth client would.
const postForm = async function (path, params) {
  const response = await fetch(path, {
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams(params),
  });
  return { status: response.status, body: await response.json() };
};

const startDeviceFlow = function (clientId) {
  return postForm(`/v1/identity/oidc/provider/${PROVIDER_NAME}/device`, {
    client_id: clientId,
    scope: 'openid',
  });
};

const pollToken = function (clientId, deviceCode) {
  return postForm(`/v1/identity/oidc/provider/${PROVIDER_NAME}/token`, {
    client_id: clientId,
    grant_type: DEVICE_GRANT_TYPE,
    device_code: deviceCode,
  });
};

const loginAsUser = async function (authMethodPath) {
  await authFormComponent.selectMethod(authMethodPath);
  await authFormComponent.username(OIDC_USER);
  await authFormComponent.password(USER_PASSWORD);
  await authFormComponent.login();
  await settled();
};

module('Acceptance | oidc device authorization', function (hooks) {
  setupApplicationTest(hooks);

  hooks.beforeEach(async function () {
    this.uid = uuidv4();
    await logout.visit();
    await settled();
    await authPage.login();
    const { authMethodPath, clientId } = await setupDeviceFlow(this.uid);
    this.authMethodPath = authMethodPath;
    this.clientId = clientId;
  });

  hooks.afterEach(async function () {
    await logout.visit();
    await authPage.login();
    await runCommands([
      `delete identity/oidc/provider/${PROVIDER_NAME}`,
      `delete identity/oidc/client/${CLIENT_NAME}`,
      `delete identity/oidc/assignment/device-assignment`,
    ]);
  });

  test('it approves a device using the complete verification URI', async function (assert) {
    const { status, body: device } = await startDeviceFlow(this.clientId);
    assert.strictEqual(status, 200, 'device authorization request succeeds');
    assert.ok(
      device.verification_uri_complete.endsWith(
        `/ui/vault/identity/oidc/provider/${PROVIDER_NAME}/device?user_code=${device.user_code}`
      ),
      'verification URI points to the UI page'
    );

    const pending = await pollToken(this.clientId, device.device_code);
    assert.strictEqual(pending.body.error, 'authorization_pending', 'token request is pending');

    await logout.visit();
    await settled();
    const url = `/vault/identity/oidc/provider/${PROVIDER_NAME}/device?user_code=${device.user_code}`;
    await visit(url);

    assert.ok(currentURL().startsWith('/vault/auth'), 'redirects to auth when no token');
    assert.ok(currentURL().includes(`redirect_to=${encodeURIComponent(url)}`), 'returns to the device page');
    assert.dom('[data-test-auth-logo]').exists('shows the login page for an OIDC provider');
    assert
      .dom('[data-test-auth-helptext]')
      .hasText(
        'Once you log in, you can connect your device. If you require login credentials, contact your administrator.',
        'explains what happens after logging in'
      );

    await loginAsUser(this.authMethodPath);
    assert.strictEqual(currentURL(), url, 'URL is as expected after login');

    // The code from the link is pre-filled, but only submitted by the user
    assert.dom(SELECTORS.form).exists('asks the user to check the code first');
    assert.dom(SELECTORS.userCodeInput).hasValue(device.user_code, 'pre-fills the code from the link');
    await click(SELECTORS.continue);

    await waitFor(SELECTORS.confirm);
    assert.dom(SELECTORS.title).hasText('Approve device');
    assert.dom(SELECTORS.clientName).hasText(CLIENT_NAME, 'shows the requesting client');
    assert.dom(SELECTORS.scopes).hasTextContaining('openid', 'shows the requested scopes');
    assert.dom(SELECTORS.userCode).hasText(device.user_code, 'shows the user code to compare');

    await click(SELECTORS.approve);
    assert.dom(SELECTORS.approved).exists('shows the approved state');
    assert.dom(SELECTORS.title).hasText('Device connected');

    const { status: tokenStatus, body: tokens } = await pollToken(this.clientId, device.device_code);
    assert.strictEqual(tokenStatus, 200, 'token request succeeds after approval');
    assert.ok(tokens.id_token, 'client receives an ID token');
    assert.ok(tokens.access_token, 'client receives an access token');
  });

  test('it lets the user enter the code manually and deny the request', async function (assert) {
    const { body: device } = await startDeviceFlow(this.clientId);

    await logout.visit();
    await settled();
    await visit(`/vault/identity/oidc/provider/${PROVIDER_NAME}/device`);
    await loginAsUser(this.authMethodPath);

    assert.dom(SELECTORS.form).exists('shows the code entry form');
    assert.dom(SELECTORS.title).hasText('Connect a device');

    await fillIn(SELECTORS.userCodeInput, 'BBBB-BBBB');
    await click(SELECTORS.continue);
    assert
      .dom(SELECTORS.error)
      .hasTextContaining('invalid or has expired', 'shows an error for an unknown code');

    // Codes are accepted in lower case and without the dash
    await fillIn(SELECTORS.userCodeInput, device.user_code.replace('-', '').toLowerCase());
    await click(SELECTORS.continue);
    await waitFor(SELECTORS.confirm);
    assert.dom(SELECTORS.clientName).hasText(CLIENT_NAME);

    await click(SELECTORS.deny);
    assert.dom(SELECTORS.denied).exists('shows the denied state');

    const { body } = await pollToken(this.clientId, device.device_code);
    assert.strictEqual(body.error, 'access_denied', 'client is told that access was denied');
  });
});
