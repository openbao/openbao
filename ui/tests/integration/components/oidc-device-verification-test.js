/**
 * Copyright (c) 2026 OpenBao a Series of LF Projects, LLC
 * SPDX-License-Identifier: MPL-2.0
 */

import { module, test } from 'qunit';
import { setupRenderingTest } from 'ember-qunit';
import { setupMirage } from 'ember-cli-mirage/test-support';
import { click, fillIn, find, render, waitUntil } from '@ember/test-helpers';
import { hbs } from 'ember-cli-htmlbars';
import { Response } from 'miragejs';

const AUTHORIZE_PATH = '/identity/oidc/provider/test-provider/authorize';

const PENDING_REQUEST = {
  client_id: 'abc123',
  client_name: 'my-cli',
  expires_in: 500,
  scopes: ['openid', 'user'],
  status: 'pending',
  user_code: 'WDJB-MJHT',
};

module('Integration | Component | oidc-device-verification', function (hooks) {
  setupRenderingTest(hooks);
  setupMirage(hooks);

  test('it looks up and approves a request', async function (assert) {
    this.server.get(AUTHORIZE_PATH, (schema, req) => {
      assert.strictEqual(req.queryParams.user_code, 'wdjb mjht', 'sends the code as entered');
      return PENDING_REQUEST;
    });
    this.server.post(AUTHORIZE_PATH, (schema, req) => {
      assert.deepEqual(
        JSON.parse(req.requestBody),
        { user_code: 'WDJB-MJHT', approve: true },
        'approves the request using the normalized user code'
      );
      return { ...PENDING_REQUEST, status: 'approved' };
    });

    await render(hbs`<OidcDeviceVerification @providerName="test-provider" />`);
    await fillIn('[data-test-device-user-code-input]', 'wdjb mjht');
    await click('[data-test-device-continue]');

    assert.dom('[data-test-device-client-name]').hasText('my-cli');
    assert.dom('[data-test-device-user-code]').hasText('WDJB-MJHT');

    await click('[data-test-device-approve]');
    assert.dom('[data-test-device-approved]').exists('shows the approved state');
  });

  test('it keeps the confirm step with disabled buttons while a decision is sent', async function (assert) {
    this.server.get(AUTHORIZE_PATH, () => PENDING_REQUEST);
    this.server.post(AUTHORIZE_PATH, () => ({ ...PENDING_REQUEST, status: 'denied' }), { timing: 200 });

    await render(hbs`<OidcDeviceVerification @providerName="test-provider" @userCode="WDJB-MJHT" />`);
    await click('[data-test-device-continue]');

    const deciding = click('[data-test-device-deny]');
    await waitUntil(() => find('[data-test-device-deny]')?.disabled);
    assert.dom('[data-test-device-confirm]').exists('stays on the confirm step');
    assert.dom('[data-test-device-approve]').isDisabled();
    assert.dom('[data-test-device-deny]').isDisabled();
    assert.dom('[data-test-device-deny]').hasClass('is-loading', 'shows which decision is being sent');
    assert.dom('[data-test-device-form]').doesNotExist('does not show the code entry form');

    await deciding;
    assert.dom('[data-test-device-denied]').exists();
  });

  test('it pre-fills a code from a link without looking it up', async function (assert) {
    this.server.get(AUTHORIZE_PATH, () => {
      assert.step('lookup');
      return PENDING_REQUEST;
    });

    await render(hbs`<OidcDeviceVerification @providerName="test-provider" @userCode="WDJB-MJHT" />`);
    assert.dom('[data-test-device-user-code-input]').hasValue('WDJB-MJHT');
    assert
      .dom('[data-test-device-user-code-label]')
      .hasText('Check that this is the code shown on your device');
    assert.verifySteps([], 'nothing is requested before the user continues');

    await click('[data-test-device-continue]');
    assert.verifySteps(['lookup']);
    assert.dom('[data-test-device-confirm]').exists();
  });

  test('it shows an error when too many invalid codes were entered', async function (assert) {
    this.server.get(
      AUTHORIZE_PATH,
      () =>
        new Response(
          429,
          {},
          {
            error: 'too_many_attempts',
            error_description: 'too many invalid user codes, try again in 600 seconds',
          }
        )
    );

    await render(hbs`<OidcDeviceVerification @providerName="test-provider" @userCode="WDJB-MJHT" />`);
    await click('[data-test-device-continue]');

    assert.dom('[data-test-device-form]').exists('stays on the code entry form');
    assert
      .dom('[data-test-device-error]')
      .hasText('Too many invalid codes were entered. Wait a few minutes and try again.');
  });

  test('it asks to log in again when permission is denied', async function (assert) {
    this.server.get(AUTHORIZE_PATH, () => new Response(403, {}, { errors: ['permission denied'] }));
    this.onReauthenticate = () => assert.step('reauthenticate');

    await render(hbs`
      <OidcDeviceVerification
        @providerName="test-provider"
        @userCode="WDJB-MJHT"
        @onReauthenticate={{this.onReauthenticate}}
      />
    `);
    await click('[data-test-device-continue]');

    assert.verifySteps(['reauthenticate']);
  });
});
