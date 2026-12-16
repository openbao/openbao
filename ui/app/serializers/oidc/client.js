/**
 * Copyright (c) HashiCorp, Inc.
 * SPDX-License-Identifier: MPL-2.0
 */

import ApplicationSerializer from '../application';

// Clients created before authorization_code could be configured return null,
// which the API treats as enabled. Normalize it so that forms don't show the
// flow as disabled and switch it off on save.
const normalizeAuthorizationCode = (client) => ({
  ...client,
  authorization_code: client.authorization_code ?? true,
});

export default class OidcClientSerializer extends ApplicationSerializer {
  primaryKey = 'name';

  // rehydrate each client model so all model attributes are accessible from the LIST response
  normalizeItems(payload) {
    if (payload.data) {
      if (payload.data?.keys && Array.isArray(payload.data.keys)) {
        return payload.data.keys.map((key) =>
          normalizeAuthorizationCode({ name: key, ...payload.data.key_info[key] })
        );
      }
      Object.assign(payload, normalizeAuthorizationCode(payload.data));
      delete payload.data;
    }
    return payload;
  }
}
