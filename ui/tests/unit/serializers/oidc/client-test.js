/**
 * Copyright (c) 2026 OpenBao a Series of LF Projects, LLC
 * SPDX-License-Identifier: MPL-2.0
 */

import { module, test } from 'qunit';
import { setupTest } from 'ember-qunit';

module('Unit | Serializer | oidc/client', function (hooks) {
  setupTest(hooks);

  hooks.beforeEach(function () {
    this.serializer = this.owner.lookup('serializer:oidc/client');
  });

  test('it treats an unset authorization_code as enabled when reading a client', function (assert) {
    const payload = this.serializer.normalizeItems({
      data: { client_type: 'confidential', authorization_code: null, device_code: true },
    });
    assert.true(payload.authorization_code, 'null authorization_code is normalized to true');
    assert.true(payload.device_code, 'other fields are kept');
  });

  test('it keeps an explicitly disabled authorization_code', function (assert) {
    const payload = this.serializer.normalizeItems({ data: { authorization_code: false } });
    assert.false(payload.authorization_code);
  });

  test('it treats an unset authorization_code as enabled when listing clients', function (assert) {
    const items = this.serializer.normalizeItems({
      data: {
        keys: ['legacy', 'disabled'],
        key_info: {
          legacy: { authorization_code: null },
          disabled: { authorization_code: false },
        },
      },
    });
    assert.deepEqual(
      items.map(({ name, authorization_code }) => ({ name, authorization_code })),
      [
        { name: 'legacy', authorization_code: true },
        { name: 'disabled', authorization_code: false },
      ]
    );
  });
});
